use crate::evidence::SourceChecker;
use crate::home::{BriefMode, Home, normalize_path_key};
use crate::vault::Vault;
use crate::{McResult, utc_now};
use rusqlite::params;
use serde::Serialize;
use std::fmt::Write;
use std::path::{Path, PathBuf};

pub use crate::evidence::SOURCE_PAGE_SIZE as PAGE_SIZE;
pub const MAX_PAGE_SIZE: u32 = 1000;

impl Vault {
    pub fn observe_retrieval(
        &self,
        operation: &str,
        mode: &str,
        text: &str,
        started: std::time::Instant,
    ) {
        if !self.scope.starts_with("project:") {
            return;
        }
        let elapsed = started.elapsed().as_millis() as i64;
        let mode = if mode == "exact_identifier" {
            "exact"
        } else if mode.contains("onnx-bge") {
            "onnx"
        } else if mode.is_empty() {
            "brief"
        } else {
            "other"
        };
        let observed = crate::utc_now();
        let estimate = crate::format::estimate_tokens(text);
        let items = text
            .lines()
            .filter(|line| line.starts_with("M:") || line.starts_with("C:"))
            .count();
        let empty = operation.ends_with("recall") && items == 0;
        let result = self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS retrieval_daily_v1(
              day TEXT NOT NULL, operation TEXT NOT NULL, mode TEXT NOT NULL,
              calls INTEGER NOT NULL, empty INTEGER NOT NULL, elapsed_ms INTEGER NOT NULL,
              output_bytes INTEGER NOT NULL, estimated_tokens INTEGER NOT NULL,
              PRIMARY KEY(day,operation,mode))"
        ).and_then(|()| self.conn.execute(
            "INSERT INTO retrieval_daily_v1 VALUES(?,?,?,1,?,?,?,?)
             ON CONFLICT(day,operation,mode) DO UPDATE SET calls=calls+1,
             empty=empty+excluded.empty,elapsed_ms=elapsed_ms+excluded.elapsed_ms,
             output_bytes=output_bytes+excluded.output_bytes,estimated_tokens=estimated_tokens+excluded.estimated_tokens",
            params![&observed[..10],operation,mode,empty,elapsed,text.len() as i64,estimate as i64],
        ));
        if result.is_err() {
            eprintln!("MemoryCore: local retrieval measurement unavailable");
        }
    }
}

pub fn metrics(home: &Home, project: &Path) -> McResult<serde_json::Value> {
    let session = ReviewSession::open(home, project)?;
    let connection = &session.vault.conn;
    let mut rows = Vec::new();
    if connection.table_exists(None, "retrieval_daily_v1")? {
        let mut statement = connection.prepare(
            "SELECT day,operation,mode,calls,empty,elapsed_ms,output_bytes,estimated_tokens
             FROM retrieval_daily_v1 WHERE day BETWEEN date('now','-29 days') AND date('now')
             ORDER BY day,operation,mode",
        )?;
        for row in statement.query_map([], |row| {
            Ok(serde_json::json!({
                "day_utc": row.get::<_,String>(0)?, "operation": row.get::<_,String>(1)?,
                "mode": row.get::<_,String>(2)?, "calls": row.get::<_,i64>(3)?,
                "empty": row.get::<_,i64>(4)?, "elapsed_ms": row.get::<_,i64>(5)?,
                "output_bytes": row.get::<_,i64>(6)?, "estimated_tokens": row.get::<_,i64>(7)?
            }))
        })? {
            rows.push(row?);
        }
    }
    let stats = session.vault.stats()?;
    Ok(serde_json::json!({
        "schema_version":1,"checked_at":utc_now(),"retrieval_daily":rows,
        "captured_events":stats.captured_events,"captured_chats":stats.captured_chats,
        "pending_proposals":stats.pending_proposals,"accepted_proposals":stats.accepted_proposals,
        "rejected_proposals":stats.rejected_proposals,"curated_active":stats.curated_active,
        "sources":ReviewSummary::scan(home,project)?
    }))
}

#[derive(Debug, Serialize)]
pub struct Finding {
    memory_id: String,
    states: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Review {
    pub schema_version: u8,
    checked_at: String,
    pub checked: usize,
    pub current: usize,
    pub unlinked: usize,
    pub findings: Vec<Finding>,
    next_after: Option<String>,
    brief_mode: BriefMode,
}

#[derive(Debug, Serialize)]
pub struct ReviewSummary {
    pub schema_version: u8,
    pub checked_at: String,
    pub checked: usize,
    pub current: usize,
    pub unlinked: usize,
    pub needs_review: usize,
}

struct ReviewSession {
    root: PathBuf,
    vault: Vault,
    brief_mode: BriefMode,
}

fn valid_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl ReviewSession {
    fn open(home: &Home, project: &Path) -> McResult<Self> {
        let config = home.load_config()?;
        let root = home.resolve_project_root(project, &config)?;
        let project_key = normalize_path_key(&root);
        let entry = config
            .projects
            .values()
            .find(|entry| normalize_path_key(Path::new(&entry.path)) == project_key)
            .ok_or("no registered project here; select an existing project with --project")?;
        let (directory, scope) = home.vault_dir_for_entry(entry);
        if !directory.try_exists()? {
            return Err("no existing project vault to review; no files were created".into());
        }
        Ok(Self {
            vault: Vault::open_read_only(directory, scope)?,
            brief_mode: Home::effective_brief_mode(&root, &config, entry.brief_mode, None),
            root,
        })
    }

    fn page(&self, after: Option<&str>, limit: u32) -> McResult<Review> {
        let mut review = Review {
            schema_version: 1,
            checked_at: utc_now(),
            checked: 0,
            current: 0,
            unlinked: 0,
            findings: Vec::new(),
            next_after: None,
            brief_mode: self.brief_mode,
        };
        let mut ids = self
            .vault
            .conn
            .prepare_cached(
                "SELECT memory_id FROM memories WHERE scope=? AND status=0 AND memory_id>?
             ORDER BY memory_id LIMIT ?",
            )?
            .query_map(
                params![
                    self.vault.scope,
                    after.unwrap_or_default().to_ascii_lowercase(),
                    limit + 1
                ],
                |row| row.get::<_, String>(0),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if ids
            .iter()
            .any(|id| !valid_id(id) || id.bytes().any(|byte| byte.is_ascii_uppercase()))
        {
            return Err("project contains an invalid memory identifier".into());
        }
        if ids.len() > limit as usize {
            ids.pop();
            review.next_after = ids.last().cloned();
        }
        review.checked = ids.len();
        let mut checks = SourceChecker::new(&self.vault, &self.root).check_page(&ids)?;
        for memory_id in ids {
            let Some(check) = checks.remove(&memory_id) else {
                review.unlinked += 1;
                continue;
            };
            if check.needs_review {
                review.findings.push(Finding {
                    memory_id,
                    states: check.states.into_iter().collect(),
                });
            } else {
                review.current += 1;
            }
        }
        Ok(review)
    }
}

impl ReviewSummary {
    pub fn scan(home: &Home, project: &Path) -> McResult<Self> {
        let session = ReviewSession::open(home, project)?;
        let transaction = session.vault.conn.unchecked_transaction()?;
        let mut total = Self {
            schema_version: 1,
            checked_at: utc_now(),
            checked: 0,
            current: 0,
            unlinked: 0,
            needs_review: 0,
        };
        let mut after = None;
        loop {
            let page = session.page(after.as_deref(), PAGE_SIZE)?;
            total.checked += page.checked;
            total.current += page.current;
            total.unlinked += page.unlinked;
            total.needs_review += page.findings.len();
            after = page.next_after;
            if after.is_none() {
                break;
            }
        }
        transaction.commit()?;
        Ok(total)
    }

    pub fn text(&self) -> String {
        format!(
            "Project source review  |  {}\n{} checked   {} current   {} unlinked   {} need review\n",
            self.checked_at, self.checked, self.current, self.unlinked, self.needs_review
        )
    }
}

impl Review {
    pub fn scan(home: &Home, project: &Path, after: Option<&str>, limit: u32) -> McResult<Self> {
        if !(1..=MAX_PAGE_SIZE).contains(&limit) {
            return Err("review limit must be between 1 and 1000".into());
        }
        if after.is_some_and(|value| !valid_id(value)) {
            return Err("use the full 32-digit hexadecimal next_after cursor".into());
        }
        let session = ReviewSession::open(home, project)?;
        let transaction = session.vault.conn.unchecked_transaction()?;
        let review = session.page(after, limit)?;
        transaction.commit()?;
        Ok(review)
    }

    pub fn needs_attention(&self) -> bool {
        !self.findings.is_empty() || self.next_after.is_some()
    }

    pub fn text(&self) -> String {
        let mut output = format!(
            "Source review  |  {}\n{} checked   {} current   {} unlinked   {} need review\n",
            self.checked_at,
            self.checked,
            self.current,
            self.unlinked,
            self.findings.len()
        );
        if self.checked == 0 {
            output.push_str("No active memories on this page.\n");
        } else if self.findings.is_empty() {
            output
                .push_str("No source problems on this page. Unlinked entries are not verified.\n");
        }
        for finding in &self.findings {
            let _ = writeln!(
                output,
                "mc inspect M:{}  |  {}",
                finding.memory_id,
                finding.states.join(", ")
            );
        }
        if let Some(cursor) = &self.next_after {
            let _ = writeln!(output, "More records: mc review --after {cursor}");
        }
        output
    }

    pub fn html(&self) -> McResult<String> {
        if self.brief_mode == BriefMode::PointerOnly {
            return Err(
                "HTML is disabled for pointer-only projects; use mc review in the terminal".into(),
            );
        }
        let mut page = format!(
            r##"<!doctype html>
<html lang="en-AU">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Source review · MemoryCore</title>
<style>{}</style>
</head>
<body>
<a class="skip" href="#queue">Skip to findings</a>
<header><div class="wrap bar"><b><span class="mark" aria-hidden="true"></span>MemoryCore</b><span>Offline report</span></div></header>
<main class="wrap">
<p class="kicker">Project memory</p>
<h1>Source review</h1>
<p class="stamp">Checked <time datetime="{}">{}</time></p>
<h2 class="total">Active records on this page: {}</h2>
<dl class="counts">
<div class="issue"><dt>Needs review</dt><dd>{}</dd></div>
<div class="good"><dt>Current</dt><dd>{}</dd></div>
<div><dt>Unlinked</dt><dd>{}</dd></div>
</dl>
<div class="layout">
<section id="queue" aria-labelledby="findings" tabindex="-1"><h2 id="findings">Findings</h2>"##,
            include_str!("review.css"),
            self.checked_at,
            self.checked_at
                .parse::<jiff::Timestamp>()?
                .strftime("%d %B %Y at %H:%M Coordinated Universal Time"),
            self.checked,
            self.findings.len(),
            self.current,
            self.unlinked
        );
        if self.checked == 0 {
            page.push_str("<p>No active memories on this page.</p><p>Save a memory with a source file to check it here.</p>");
        } else if self.findings.is_empty() {
            page.push_str("<p>No linked sources need review on this page. We could not check records without a link.</p>");
        } else {
            page.push_str("<p>Open a record to see what changed and how to check it. With a keyboard, use Tab, then Enter or Space.</p>");
            for (index, finding) in self.findings.iter().enumerate() {
                let label = if finding.states.contains(&"changed") {
                    "File changed"
                } else if finding.states.contains(&"captured_event_unavailable") {
                    "Conversation unavailable"
                } else {
                    "Source unavailable"
                };
                write!(
                    page,
                    r#"<details><summary><strong>{}. {label}</strong> <code>M:{}</code></summary><div class="body">"#,
                    index + 1,
                    &finding.memory_id[..8]
                )?;
                for state in &finding.states {
                    let description = match *state {
                        "changed" => "The file has changed since you linked it to this memory.",
                        "unavailable_or_outside_project" => {
                            "The file could not be read within this project. Check its location and permissions."
                        }
                        "captured_event_unavailable" => {
                            "The linked conversation turn is missing, hidden or excluded."
                        }
                        "captured_event_available" => "The linked conversation turn is available.",
                        "verified_unchanged" => "The linked file has not changed.",
                        _ => "The source type is not supported by this release.",
                    };
                    write!(page, "<p>{description}</p>")?;
                }
                write!(
                    page,
                    r#"<p>To see the memory, open a terminal in the original project folder and run:</p><code class="command">mc inspect M:{}</code></div></details>"#,
                    finding.memory_id
                )?;
            }
        }
        if let Some(cursor) = &self.next_after {
            write!(
                page,
                r#"<section class="more"><h3>More records to check</h3><p>For the next page, run this command in the original project folder:</p><code class="command">mc review --after {cursor}</code></section>"#
            )?;
        }
        page.push_str(r#"</section>
<aside aria-labelledby="guide"><h2 id="guide">Reading the results</h2>
<p><strong>Needs review</strong> means a source changed or we could not check it. Read the original before using the memory.</p>
<p><strong>Current</strong> means the linked files are unchanged or the chat messages are still visible. The memory may still be wrong.</p>
<p><strong>Unlinked</strong> means there is no saved source to check.</p>
<h3>Reading a command</h3>
<p><code>mc</code> starts MemoryCore. <code>M:</code> marks a memory number. The command uses the full number, not the short form in the heading.</p></aside>
</div></main>
<footer class="wrap">Keep this report private. It does not update itself. Run <code>mc review --summary</code> to check all records again.</footer>
</body></html>"#);
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs};

    #[test]
    fn whole_review_includes_last_partial_page_and_excludes_forgotten_rows() {
        let fixture = env::temp_dir().join(format!("mc-review-pages-{}", uuid::Uuid::new_v4()));
        let project = fixture.join("sample");
        fs::create_dir_all(&project).unwrap();
        fs::write(project.join("AGENTS.md"), "Synthetic project").unwrap();
        let home = Home::open(fixture.join("store")).unwrap();
        let mut config = home.load_config().unwrap();
        let root = home.resolve_project_root(&project, &config).unwrap();
        let entry = home
            .ensure_project_registered(&mut config, &root, None)
            .unwrap();
        let (directory, scope) = home.vault_dir_for_entry(&entry);
        let vault = Vault::open(directory, scope).unwrap();
        assert_eq!(ReviewSummary::scan(&home, &project).unwrap().checked, 0);
        vault.conn.execute(
            "WITH RECURSIVE sequence(num) AS (VALUES(1) UNION ALL SELECT num+1 FROM sequence WHERE num<?1)
             INSERT INTO memories(memory_id,scope,kind,subject,summary,created_at,updated_at,status)
             SELECT printf('%032x',num),?2,'semantic','Private subject','Private text','2026','2026',num=?1 FROM sequence",
            rusqlite::params![PAGE_SIZE + 2, vault.scope],
        ).unwrap();
        for number in [1, PAGE_SIZE + 1, PAGE_SIZE + 2] {
            vault.conn.execute(
                "INSERT INTO memory_evidence(scope,memory_id,source_type,locator,created_at) VALUES(?,?,'local_file','missing.txt','2026')",
                rusqlite::params![vault.scope, format!("{number:032x}")],
            ).unwrap();
        }
        let page = Review::scan(&home, &project, None, PAGE_SIZE).unwrap();
        assert_eq!(page.findings.len(), 1);
        let summary = ReviewSummary::scan(&home, &project).unwrap();
        assert_eq!(summary.checked, PAGE_SIZE as usize + 1);
        assert_eq!(summary.needs_review, 2);
        assert_eq!(summary.unlinked, PAGE_SIZE as usize - 1);
        assert!(!summary.text().contains("Private"));
        drop(vault);
        fs::remove_dir_all(fixture).unwrap();
    }
}
