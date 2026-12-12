use crate::evidence::SourceChecker;
use crate::home::{BriefMode, Home, normalize_path_key};
use crate::vault::Vault;
use crate::{McResult, utc_now};
use rusqlite::params;
use serde::Serialize;
use std::fmt::Write;
use std::path::Path;

pub const PAGE_SIZE: u32 = 250;
pub const MAX_PAGE_SIZE: u32 = 1000;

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

fn valid_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl Review {
    pub fn scan(home: &Home, project: &Path, after: Option<&str>, limit: u32) -> McResult<Self> {
        if !(1..=MAX_PAGE_SIZE).contains(&limit) {
            return Err("review limit must be between 1 and 1000".into());
        }
        if after.is_some_and(|value| !valid_id(value)) {
            return Err("use the full 32-digit hexadecimal next_after cursor".into());
        }
        let config = home.load_config()?;
        let root = home.resolve_project_root(project, &config)?;
        let project_key = normalize_path_key(&root);
        let entry = config
            .projects
            .values()
            .find(|entry| normalize_path_key(Path::new(&entry.path)) == project_key)
            .ok_or("no registered project here; select an existing project with --project")?;
        let (directory, scope) = home.vault_dir_for_entry(entry);
        let mut review = Self {
            schema_version: 1,
            checked_at: utc_now(),
            checked: 0,
            current: 0,
            unlinked: 0,
            findings: Vec::new(),
            next_after: None,
            brief_mode: Home::effective_brief_mode(&root, &config, entry.brief_mode, None),
        };
        if !directory.try_exists()? {
            return Err("no existing project vault to review; no files were created".into());
        }
        let vault = Vault::open_read_only(directory, scope)?;
        let transaction = vault.conn.unchecked_transaction()?;
        let mut ids = transaction
            .prepare(
                "SELECT memory_id FROM memories WHERE scope=? AND status=0 AND memory_id>?
             ORDER BY memory_id LIMIT ?",
            )?
            .query_map(
                params![
                    vault.scope,
                    after.unwrap_or_default().to_ascii_lowercase(),
                    limit + 1
                ],
                |row| row.get::<_, String>(0),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if ids.iter().any(|id| !valid_id(id)) {
            return Err("project contains an invalid memory identifier".into());
        }
        if ids.len() > limit as usize {
            ids.pop();
            review.next_after = ids.last().cloned();
        }
        review.checked = ids.len();
        let mut checker = SourceChecker::new(&vault, &root);
        for memory_id in ids {
            let check = checker.check(&memory_id)?;
            if check.states.is_empty() {
                review.unlinked += 1;
            } else if check.needs_review {
                review.findings.push(Finding {
                    memory_id,
                    states: check.states.into_iter().collect(),
                });
            } else {
                review.current += 1;
            }
        }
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
<p class="stamp">Checked <time datetime="{}">{}</time> · {} active records on this page</p>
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
                .strftime("%d %b %Y at %H:%M UTC"),
            self.checked,
            self.findings.len(),
            self.current,
            self.unlinked
        );
        if self.checked == 0 {
            page.push_str("<p>No active memories on this page.</p>");
        } else if self.findings.is_empty() {
            page.push_str("<p>No linked sources need review on this page. Unlinked records have not been verified.</p>");
        } else {
            page.push_str("<p>Expand a record to see what changed and how to check it.</p>");
            for finding in &self.findings {
                let label = if finding.states.contains(&"changed") {
                    "File changed"
                } else if finding.states.contains(&"captured_event_unavailable") {
                    "Conversation unavailable"
                } else {
                    "Source unavailable"
                };
                write!(
                    page,
                    r#"<details><summary><strong>{label}</strong> <code>M:{}</code></summary><div class="body">"#,
                    &finding.memory_id[..8]
                )?;
                for state in &finding.states {
                    let description = match *state {
                        "changed" => {
                            "The file no longer matches the fingerprint saved with this memory."
                        }
                        "unavailable_or_outside_project" => {
                            "The file could not be read within this project. Check its location and permissions."
                        }
                        "captured_event_unavailable" => {
                            "The linked conversation turn is missing, hidden or excluded."
                        }
                        "captured_event_available" => "The linked conversation turn is available.",
                        "verified_unchanged" => "The linked file matches the saved fingerprint.",
                        _ => "The source type is not supported by this release.",
                    };
                    write!(page, "<p>{description}</p>")?;
                }
                write!(
                    page,
                    r#"<p>In the original project directory, run:</p><code class="command">mc inspect M:{}</code></div></details>"#,
                    finding.memory_id
                )?;
            }
        }
        if let Some(cursor) = &self.next_after {
            write!(
                page,
                r#"<section class="more"><h3>More records to check</h3><p>This page is not the end of the review. Continue in the original project:</p><code class="command">mc review --after {cursor}</code></section>"#
            )?;
        }
        page.push_str(r#"</section>
<aside aria-labelledby="guide"><h2 id="guide">Reading the results</h2>
<p><strong>Needs review</strong> means at least one link changed or could not be checked. Compare the original source before using the memory.</p>
<p><strong>Current</strong> means linked files match their saved fingerprints or linked turns are visible. It does not prove the memory is true.</p>
<p><strong>Unlinked</strong> means there is no saved source to check.</p></aside>
</div></main>
<footer class="wrap">Point-in-time report. Run <code>mc review</code> for a fresh check. Keep these record IDs private.</footer>
</body></html>"#);
        Ok(page)
    }
}
