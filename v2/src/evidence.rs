//! Verified pointers and reviewable relationships for curated project memories.
use crate::McResult;
use crate::crypto::sha256_file;
use crate::policy::redact_text;
use crate::vault::{MemoryRecord, Vault, map_memory};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

const MAX_PREVIEW_BYTES: u64 = 64 * 1024;
const MAX_PREVIEW_TEXT_BYTES: usize = 1600;
pub const SOURCE_PAGE_SIZE: u32 = 250;

fn preview_is_sensitive_filename(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let full = path.to_string_lossy().to_ascii_lowercase();
    name.starts_with(".env")
        || [
            "secret",
            "credential",
            "token",
            "auth.json",
            "private",
            "keystore",
        ]
        .iter()
        .any(|part| name.contains(part))
        || [
            ".key", ".pem", ".p12", ".pfx", ".p8", ".jks", ".kdbx", ".sqlite", ".sqlite3", ".db",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
        || [
            "\\.ssh\\",
            "\\.aws\\",
            "\\.azure\\",
            "\\.config\\gcloud\\",
            "\\browser\\",
            "\\cookies",
        ]
        .iter()
        .any(|part| full.contains(part))
}

fn is_plain_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| {
        !text
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t' | '\u{000c}'))
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EvidenceDraft {
    LocalFile {
        relative_path: String,
        expected_sha256: Option<String>,
    },
    CapturedEvent {
        event_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryWrite {
    pub kind: String,
    pub subject: String,
    pub summary: String,
    pub keywords: String,
    pub pinned: bool,
    pub source: String,
    pub evidence: Option<EvidenceDraft>,
    pub supersedes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceView {
    pub source_type: String,
    pub locator: String,
    pub expected_sha256: Option<String>,
    pub current_status: String,
    pub content_preview: Option<String>,
    pub preview_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRelation {
    pub relation: String,
    pub related_memory_id: String,
    pub related_subject: String,
    pub related_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryEvidenceView {
    pub memory: MemoryRecord,
    pub proposal_ids: Vec<String>,
    pub evidence: Vec<EvidenceView>,
    pub relations: Vec<MemoryRelation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopicGroup {
    pub topic: String,
    pub memory_count: usize,
    pub memories: Vec<MemoryRecord>,
}

#[derive(Debug)]
struct PreparedEvidence {
    source_type: &'static str,
    locator: String,
    expected_sha256: Option<String>,
    captured_event_id: Option<String>,
}

#[derive(Default)]
pub(crate) struct SourceCheck {
    pub states: BTreeSet<&'static str>,
    pub needs_review: bool,
}

pub(crate) struct SourceChecker<'scope> {
    vault: &'scope Vault,
    root: &'scope Path,
    file_hashes: HashMap<String, Option<String>>,
}

impl<'scope> SourceChecker<'scope> {
    pub fn new(vault: &'scope Vault, root: &'scope Path) -> Self {
        Self {
            vault,
            root,
            file_hashes: HashMap::new(),
        }
    }

    pub fn check_page(
        &mut self,
        ids: &[impl AsRef<str> + Serialize],
    ) -> McResult<HashMap<String, SourceCheck>> {
        let mut checks = HashMap::new();
        if ids.is_empty() {
            return Ok(checks);
        }
        let mut stmt = self.vault.conn.prepare_cached(
            "SELECT source_type, locator, expected_sha256, captured_event_id, memory_id
             FROM memory_evidence WHERE scope=? AND memory_id IN (SELECT value FROM json_each(?))",
        )?;
        let mut links = stmt.query(params![self.vault.scope, serde_json::to_string(ids)?])?;
        while let Some(link) = links.next()? {
            let memory_id: String = link.get(4)?;
            self.check_link(link, checks.entry(memory_id).or_default())?;
        }
        Ok(checks)
    }

    fn check_link(&mut self, link: &rusqlite::Row<'_>, check: &mut SourceCheck) -> McResult<()> {
        let source_type: String = link.get(0)?;
        let state = match source_type.as_str() {
            "local_file" => {
                let locator: String = link.get(1)?;
                let expected: Option<String> = link.get(2)?;
                let actual = self.file_hashes.entry(locator).or_insert_with_key(|path| {
                    local_file(self.root, path).ok().map(|(_, hash)| hash)
                });
                match actual {
                    None => "unavailable_or_outside_project",
                    Some(hash) if Some(hash.as_str()) == expected.as_deref() => {
                        "verified_unchanged"
                    }
                    Some(_) => "changed",
                }
            }
            "captured_event" => {
                let event_id: Option<String> = link.get(3)?;
                if let Some(id) = event_id
                    && self.vault.captured_event_status(&id)?.is_some()
                {
                    "captured_event_available"
                } else {
                    "captured_event_unavailable"
                }
            }
            _ => "unsupported_source",
        };
        check.needs_review |= !matches!(state, "verified_unchanged" | "captured_event_available");
        check.states.insert(state);
        Ok(())
    }
}

fn local_file(root: &Path, relative: &str) -> McResult<(PathBuf, String)> {
    let relative_path = Path::new(relative);
    if relative.trim().is_empty()
        || relative_path.is_absolute()
        || relative_path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err("evidence path must be a normal relative path within the project".into());
    }
    let root = root.canonicalize()?;
    let path = root.join(relative_path).canonicalize()?;
    if !path.starts_with(&root) || !path.is_file() {
        return Err("evidence file must be a regular file inside the project".into());
    }
    let hash = sha256_file(&path)?;
    Ok((path, hash))
}

impl Vault {
    fn prepare_evidence(
        &self,
        root: &Path,
        draft: Option<&EvidenceDraft>,
    ) -> McResult<Option<PreparedEvidence>> {
        let Some(draft) = draft else {
            return Ok(None);
        };
        match draft {
            EvidenceDraft::LocalFile {
                relative_path,
                expected_sha256,
            } => {
                let (path, actual_hash) = local_file(root, relative_path)?;
                if expected_sha256
                    .as_deref()
                    .is_some_and(|expected| !expected.eq_ignore_ascii_case(&actual_hash))
                {
                    return Err("evidence file SHA-256 does not match".into());
                }
                let canonical_root = root.canonicalize()?;
                let stored_relative = path
                    .strip_prefix(canonical_root)
                    .map_err(|_| "evidence file is outside the project")?
                    .to_string_lossy()
                    .replace('\\', "/");
                Ok(Some(PreparedEvidence {
                    source_type: "local_file",
                    locator: stored_relative,
                    expected_sha256: Some(actual_hash),
                    captured_event_id: None,
                }))
            }
            EvidenceDraft::CapturedEvent { event_id } => {
                let resolved_event_id = self.resolve_event_id(event_id)?;
                if self.read_captured_event(&resolved_event_id)?.is_none() {
                    return Err("captured evidence event is unavailable in this project".into());
                }
                Ok(Some(PreparedEvidence {
                    source_type: "captured_event",
                    locator: format!("event:{}", resolved_event_id),
                    expected_sha256: None,
                    captured_event_id: Some(resolved_event_id),
                }))
            }
        }
    }

    /// Save a memory and its evidence/correction links as one SQLite transaction.
    pub fn save_with_evidence(
        &self,
        write: &MemoryWrite,
        mut semantic: Option<&mut crate::semantic::SemanticEngine>,
        max_backups: usize,
        project_root: &Path,
    ) -> McResult<MemoryRecord> {
        self.prepare_evidence(project_root, write.evidence.as_ref())?;
        if max_backups > 0 {
            self.backup_rolling(max_backups)?;
        }
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> McResult<MemoryRecord> {
            // Check paths and hashes again after acquiring the write lock.
            let prepared = self.prepare_evidence(project_root, write.evidence.as_ref())?;
            let superseded_id = write
                .supersedes
                .as_deref()
                .map(|prefix| self.resolve_memory_id(prefix))
                .transpose()?;
            let saved = self.save_memory(
                &write.kind,
                &write.subject,
                &write.summary,
                &write.keywords,
                write.pinned,
                &write.source,
                semantic.as_deref_mut(),
                0,
            )?;
            if let Some(evidence) = prepared {
                match write
                    .evidence
                    .as_ref()
                    .ok_or("prepared evidence has no source draft")?
                {
                    EvidenceDraft::LocalFile {
                        relative_path,
                        expected_sha256,
                    } => {
                        let (_, actual_hash) = local_file(project_root, relative_path)?;
                        if evidence.expected_sha256.as_deref() != Some(actual_hash.as_str())
                            || expected_sha256.as_deref().is_some_and(|expected| {
                                !expected.eq_ignore_ascii_case(&actual_hash)
                            })
                        {
                            return Err(
                                "evidence file changed while the memory was being saved".into()
                            );
                        }
                    }
                    EvidenceDraft::CapturedEvent { .. } => {
                        if evidence
                            .captured_event_id
                            .as_deref()
                            .map(|event_id| self.captured_event_status(event_id))
                            .transpose()?
                            .flatten()
                            .is_none()
                        {
                            return Err(
                                "captured evidence event became unavailable while saving".into()
                            );
                        }
                    }
                }
                self.conn.execute(
                    "INSERT INTO memory_evidence(scope,memory_id,source_type,locator,expected_sha256,captured_event_id,created_at)
                     VALUES(?,?,?,?,?,?,?)",
                    params![
                        self.scope,
                        saved.memory_id,
                        evidence.source_type,
                        evidence.locator,
                        evidence.expected_sha256,
                        evidence.captured_event_id,
                        saved.created_at
                    ],
                )?;
            }
            if let Some(old_id) = superseded_id {
                let changed = self.conn.execute(
                    "UPDATE memories SET status=2, updated_at=? WHERE scope=? AND memory_id=? AND status=0",
                    params![saved.created_at, self.scope, old_id],
                )?;
                if changed != 1 {
                    return Err("superseded memory is no longer active".into());
                }
                self.conn.execute(
                    "INSERT INTO memory_relations(scope,source_memory_id,target_memory_id,relation,created_at)
                     VALUES(?,?,?,'superseded_by',?)",
                    params![self.scope, old_id, saved.memory_id, saved.created_at],
                )?;
            }
            Ok(saved)
        })();
        match result {
            Ok(saved) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(saved)
            }
            Err(error) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    /// Resolve a complete ID or an unambiguous prefix of at least eight hex characters.
    pub fn resolve_memory_id(&self, prefix: &str) -> McResult<String> {
        let prefix = prefix.trim().to_ascii_lowercase();
        if prefix.len() < 8 || prefix.len() > 32 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(
                "memory ID must be a unique prefix of at least eight hexadecimal characters".into(),
            );
        }
        let mut stmt = self.conn.prepare(
            "SELECT memory_id FROM memories WHERE scope=? AND status=0 AND substr(memory_id,1,length(?))=? LIMIT 2",
        )?;
        let rows = stmt
            .query_map(params![self.scope, prefix, prefix], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        match rows.as_slice() {
            [memory_id] => Ok(memory_id.clone()),
            [] => Err("active memory was not found".into()),
            _ => Err("memory ID prefix is ambiguous".into()),
        }
    }

    /// Resolve a visible captured-event ID or unique prefix without exposing hidden events.
    pub fn resolve_event_id(&self, prefix: &str) -> McResult<String> {
        let prefix = prefix.trim().to_ascii_lowercase();
        if prefix.len() < 8 || prefix.len() > 64 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(
                "event ID must be a unique prefix of at least eight hexadecimal characters".into(),
            );
        }
        let mut stmt = self.conn.prepare(
            "SELECT event_id FROM capture_events
             WHERE visible=1 AND substr(event_id,1,length(?))=?
               AND NOT EXISTS(
                   SELECT 1 FROM chat_policy p
                   WHERE p.client=capture_events.client
                     AND p.chat_id=capture_events.chat_id
                     AND p.excluded=1
               )
             LIMIT 2",
        )?;
        let rows = stmt
            .query_map(params![prefix, prefix], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        match rows.as_slice() {
            [event_id] => Ok(event_id.clone()),
            [] => Err("visible event was not found".into()),
            _ => Err("event ID prefix is ambiguous".into()),
        }
    }

    /// List active memory topics and bounded, deduplicated records for a project.
    pub fn browse_topics(
        &self,
        filter: Option<&str>,
        kind_filter: Option<&str>,
        limit: usize,
    ) -> McResult<Vec<TopicGroup>> {
        self.browse_topics_page(filter, kind_filter, limit, 0)
    }

    pub fn browse_topics_page(
        &self,
        filter: Option<&str>,
        kind_filter: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> McResult<Vec<TopicGroup>> {
        let filter = filter.unwrap_or("").trim().to_lowercase();
        let kind_filter = kind_filter.unwrap_or("").trim().to_lowercase();
        let limit = limit.clamp(1, 100);
        if filter.is_empty() && kind_filter.is_empty() {
            let mut stmt = self.conn.prepare(
                "SELECT topic, count(*) FROM (
                    SELECT CASE
                        WHEN trim(keywords)='' THEN kind
                        WHEN instr(replace(replace(keywords,';',','),'|',','), ',')>0
                            THEN trim(substr(replace(replace(keywords,';',','),'|',','),1,
                                      instr(replace(replace(keywords,';',','),'|',','), ',')-1))
                        ELSE trim(replace(replace(keywords,';',','),'|',','))
                    END AS topic
                    FROM memories WHERE scope=? AND status=0
                 ) GROUP BY topic ORDER BY lower(topic),topic LIMIT ? OFFSET ?",
            )?;
            let groups = stmt
                .query_map(
                    params![self.scope, limit as i64, i64::try_from(offset)?],
                    |row| {
                        Ok(TopicGroup {
                            topic: row.get(0)?,
                            memory_count: row.get::<_, i64>(1)? as usize,
                            memories: Vec::new(),
                        })
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            return Ok(groups);
        }
        let mut stmt = self.conn.prepare(
            "SELECT memory_id,kind,subject,summary,keywords,pinned,source,status,created_at,updated_at
             FROM memories
             WHERE scope=? AND status=0
               AND (?='' OR instr(lower(keywords), ?) > 0)
               AND (?='' OR lower(kind)=?)
             ORDER BY pinned DESC, updated_at DESC, memory_id
             LIMIT ? OFFSET ?",
        )?;
        let memories = stmt
            .query_map(
                params![
                    self.scope,
                    filter,
                    filter,
                    kind_filter,
                    kind_filter,
                    limit as i64,
                    i64::try_from(offset)?
                ],
                map_memory,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut groups = BTreeMap::<String, Vec<MemoryRecord>>::new();
        let mut seen = BTreeSet::new();
        for memory in memories {
            let searchable =
                format!("{} {} {}", memory.subject, memory.summary, memory.keywords).to_lowercase();
            if !filter.is_empty() && !searchable.contains(&filter) {
                continue;
            }
            if !kind_filter.is_empty() && memory.kind.to_lowercase() != kind_filter {
                continue;
            }
            if !seen.insert(memory.memory_id.clone()) {
                continue;
            }
            let topic = memory
                .keywords
                .split([',', ';', '|'])
                .map(str::trim)
                .find(|part| !part.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| memory.kind.clone());
            groups.entry(topic).or_default().push(memory);
        }
        Ok(groups
            .into_iter()
            .map(|(topic, memories)| TopicGroup {
                memory_count: memories.len(),
                topic,
                memories,
            })
            .collect())
    }

    /// Check only the emitted recall candidates for changed linked files. Records without
    /// locators remain unchanged for backwards compatibility. Stale summaries are withheld.
    pub fn guard_recall_sources(
        &self,
        memories: &mut [MemoryRecord],
        project_root: &Path,
    ) -> McResult<HashMap<String, String>> {
        let mut statuses = HashMap::new();
        for page in memories.chunks_mut(SOURCE_PAGE_SIZE as usize) {
            let ids: Vec<_> = page
                .iter()
                .map(|memory| memory.memory_id.as_str())
                .collect();
            let checks = SourceChecker::new(self, project_root).check_page(&ids)?;
            for memory in page {
                let Some(check) = checks.get(&memory.memory_id) else {
                    continue;
                };
                let state = check.states.iter().copied().collect::<Vec<_>>().join(", ");
                if check.needs_review {
                    memory.subject = "Memory requires source review".to_owned();
                    memory.summary = format!(
                        "Linked source evidence is stale or unavailable ({state}). The prior subject and summary are withheld. Run `mc inspect M:{}` to check the source.",
                        memory.memory_id
                    );
                    memory.keywords.clear();
                }
                statuses.insert(memory.memory_id.clone(), state);
            }
        }
        Ok(statuses)
    }

    /// Show the source state for an active memory. Source contents are read only in memory.
    pub fn inspect_memory(
        &self,
        prefix: &str,
        project_root: &Path,
        include_source_text: bool,
    ) -> McResult<MemoryEvidenceView> {
        let memory_id = self.resolve_memory_id(prefix)?;
        let memory = self
            .conn
            .query_row(
                "SELECT memory_id,kind,subject,summary,keywords,pinned,source,status,created_at,updated_at
                 FROM memories WHERE scope=? AND memory_id=? AND status=0",
                params![self.scope, memory_id],
                map_memory,
            )?;
        let mut stmt = self.conn.prepare(
            "SELECT source_type,locator,expected_sha256,captured_event_id FROM memory_evidence
             WHERE scope=? AND memory_id=? ORDER BY created_at",
        )?;
        let rows = stmt
            .query_map(params![self.scope, memory_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut evidence = Vec::new();
        for (source_type, locator, expected_sha256, captured_event_id) in rows {
            let (current_status, content_preview, preview_note) = if source_type == "captured_event"
            {
                match captured_event_id
                    .as_deref()
                    .map(|id| self.captured_event_status(id))
                    .transpose()?
                    .flatten()
                {
                    Some(()) => ("captured_event_available".to_owned(), None, None),
                    None => ("captured_event_unavailable".to_owned(), None, None),
                }
            } else {
                match local_file(project_root, &locator) {
                    Ok((path, hash)) if expected_sha256.as_deref() == Some(hash.as_str()) => {
                        let preview = if include_source_text {
                            if preview_is_sensitive_filename(&path) {
                                evidence.push(EvidenceView {
                                    source_type,
                                    locator,
                                    expected_sha256,
                                    current_status: "verified_unchanged".to_owned(),
                                    content_preview: None,
                                    preview_note: Some("Preview suppressed for a sensitive filename or location; the verified pointer and hash are retained.".to_owned()),
                                });
                                continue;
                            }
                            let mut prefix = Vec::new();
                            fs::File::open(&path)?
                                .take(MAX_PREVIEW_BYTES)
                                .read_to_end(&mut prefix)?;
                            if sha256_file(&path)? != hash {
                                evidence.push(EvidenceView {
                                    source_type,
                                    locator,
                                    expected_sha256,
                                    current_status: "changed".to_owned(),
                                    content_preview: None,
                                    preview_note: None,
                                });
                                continue;
                            }
                            if !is_plain_text(&prefix) {
                                evidence.push(EvidenceView {
                                    source_type,
                                    locator,
                                    expected_sha256,
                                    current_status: "verified_unchanged".to_owned(),
                                    content_preview: None,
                                    preview_note: Some("Preview suppressed because the source is binary or is not valid UTF-8; the verified pointer and hash are retained.".to_owned()),
                                });
                                continue;
                            }
                            let text = std::str::from_utf8(&prefix)
                                .expect("plain-text UTF-8 was checked above");
                            let source_was_truncated = fs::metadata(&path)?.len()
                                > MAX_PREVIEW_BYTES
                                || text.len() > MAX_PREVIEW_TEXT_BYTES;
                            let (text, redactions) = redact_text(text, MAX_PREVIEW_TEXT_BYTES);
                            (Some(text), redactions, source_was_truncated)
                        } else {
                            (None, 0, false)
                        };
                        (
                            "verified_unchanged".to_owned(),
                            preview.0,
                            include_source_text.then(|| match (preview.1 > 0, preview.2) {
                                (true, true) => "Preview was clipped and credential patterns were redacted. Check the source for exact wording.".to_owned(),
                                (true, false) => "Credential patterns were redacted. Check the source for exact wording.".to_owned(),
                                (false, true) => "Preview was clipped. Check the source for exact wording.".to_owned(),
                                (false, false) => "Preview is bounded. Check the source for exact wording.".to_owned(),
                            }),
                        )
                    }
                    Ok((_, _)) => ("changed".to_owned(), None, None),
                    Err(_) => ("unavailable_or_outside_project".to_owned(), None, None),
                }
            };
            evidence.push(EvidenceView {
                source_type,
                locator,
                expected_sha256,
                current_status,
                content_preview,
                preview_note,
            });
        }
        let relations = self.memory_relations(&memory.memory_id)?;
        let mut proposal_stmt = self.conn.prepare(
            "SELECT proposal_id FROM proposal_memory
             WHERE scope=? AND memory_id=? ORDER BY created_at DESC LIMIT 20",
        )?;
        let proposal_ids = proposal_stmt
            .query_map(params![self.scope, memory.memory_id], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(MemoryEvidenceView {
            memory,
            proposal_ids,
            evidence,
            relations,
        })
    }

    fn captured_event_status(&self, event_id: &str) -> McResult<Option<()>> {
        Ok(self.conn.prepare_cached(
                "SELECT 1 FROM capture_events event
                 LEFT JOIN chat_policy policy ON policy.client=event.client AND policy.chat_id=event.chat_id
                 WHERE event.event_id=? AND event.visible=1 AND COALESCE(policy.excluded,0)=0",
            )?
            .query_row(
                [event_id],
                |_| Ok(()),
            )
            .optional()?)
    }

    fn memory_relations(&self, memory_id: &str) -> McResult<Vec<MemoryRelation>> {
        let mut stmt = self.conn.prepare(
            "SELECT r.relation,m.memory_id,m.subject,m.status
             FROM memory_relations r JOIN memories m
               ON m.scope=r.scope AND m.memory_id=
                  CASE WHEN r.source_memory_id=? THEN r.target_memory_id ELSE r.source_memory_id END
             WHERE r.scope=? AND (r.source_memory_id=? OR r.target_memory_id=?)
               AND m.status<>1 ORDER BY r.created_at DESC LIMIT 20",
        )?;
        let rows = stmt
            .query_map(
                params![memory_id, self.scope, memory_id, memory_id],
                |row| {
                    let status: i64 = row.get(3)?;
                    Ok(MemoryRelation {
                        relation: if memory_id == row.get::<_, String>(1)? {
                            row.get(0)?
                        } else {
                            "supersedes".to_owned()
                        },
                        related_memory_id: row.get(1)?,
                        related_subject: row.get(2)?,
                        related_status: match status {
                            0 => "active",
                            1 => "forgotten",
                            2 => "superseded",
                            _ => "inactive",
                        }
                        .into(),
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::Vault;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fixture() -> (PathBuf, PathBuf, Vault) {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("mc-evidence-{stamp}"));
        fs::create_dir_all(&root).unwrap();
        let vault = Vault::open(root.join("vault"), "project:fixture".into()).unwrap();
        (root.clone(), root, vault)
    }

    fn write(
        subject: &str,
        summary: &str,
        supersedes: Option<String>,
        evidence: Option<EvidenceDraft>,
    ) -> MemoryWrite {
        MemoryWrite {
            kind: "semantic".into(),
            subject: subject.into(),
            summary: summary.into(),
            keywords: "launch, project".into(),
            pinned: false,
            source: "curated".into(),
            evidence,
            supersedes,
        }
    }

    #[test]
    fn linked_source_is_verified_and_reports_changes_and_scope() {
        let (root, project_root, vault) = fixture();
        fs::write(
            project_root.join("decision.md"),
            "The agreed launch date is 12 June.",
        )
        .unwrap();
        let saved = vault
            .save_with_evidence(
                &write(
                    "Launch date",
                    "12 June",
                    None,
                    Some(EvidenceDraft::LocalFile {
                        relative_path: "decision.md".into(),
                        expected_sha256: None,
                    }),
                ),
                None,
                0,
                &project_root,
            )
            .unwrap();
        let view = vault
            .inspect_memory(&saved.memory_id[..8], &project_root, false)
            .unwrap();
        assert_eq!(view.evidence[0].current_status, "verified_unchanged");
        assert!(view.evidence[0].content_preview.is_none());
        assert_eq!(
            vault
                .inspect_memory(&saved.memory_id, &project_root, true)
                .unwrap()
                .evidence[0]
                .content_preview
                .as_deref(),
            Some("The agreed launch date is 12 June.")
        );
        fs::write(
            project_root.join("decision.md"),
            "The agreed launch date changed.",
        )
        .unwrap();
        let changed = vault
            .inspect_memory(&saved.memory_id, &project_root, false)
            .unwrap();
        assert_eq!(changed.evidence[0].current_status, "changed");
        let (other_root, _, other) = fixture();
        assert!(
            other
                .inspect_memory(&saved.memory_id, &other_root, false)
                .is_err()
        );
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(other_root);
    }

    #[test]
    fn recall_source_guard_only_checks_candidates_and_withholds_stale_content() {
        let (root, project_root, vault) = fixture();
        fs::write(project_root.join("decision.md"), "Launch is in June.").unwrap();
        let linked = vault
            .save_with_evidence(
                &write(
                    "Launch date is June",
                    "Launch is in June.",
                    None,
                    Some(EvidenceDraft::LocalFile {
                        relative_path: "decision.md".into(),
                        expected_sha256: None,
                    }),
                ),
                None,
                0,
                &project_root,
            )
            .unwrap();
        let legacy = vault
            .save_with_evidence(
                &write("Legacy note", "Retained without a locator.", None, None),
                None,
                0,
                &project_root,
            )
            .unwrap();

        fs::write(project_root.join("decision.md"), "Launch is in July.").unwrap();
        let mut candidates = vec![linked.clone(), legacy.clone()];
        let statuses = vault
            .guard_recall_sources(&mut candidates, &project_root)
            .unwrap();
        assert_eq!(
            statuses.get(&linked.memory_id).map(String::as_str),
            Some("changed")
        );
        assert!(!candidates[0].subject.contains("June"));
        assert!(!candidates[0].summary.contains("June"));
        assert!(
            candidates[0]
                .summary
                .contains("prior subject and summary are withheld")
        );
        assert_eq!(candidates[1].subject, "Legacy note");
        assert_eq!(candidates[1].summary, "Retained without a locator.");

        fs::remove_file(project_root.join("decision.md")).unwrap();
        let mut missing = vec![linked.clone()];
        let statuses = vault
            .guard_recall_sources(&mut missing, &project_root)
            .unwrap();
        assert_eq!(
            statuses.get(&linked.memory_id).map(String::as_str),
            Some("unavailable_or_outside_project")
        );
        assert!(vault.resolve_memory_id(&legacy.memory_id[..8]).is_ok());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn sensitive_and_binary_evidence_keep_hashes_without_source_previews() {
        let (root, project_root, vault) = fixture();
        fs::write(
            project_root.join(".env.production"),
            "API_KEY=example-secret-value",
        )
        .unwrap();
        fs::write(
            project_root.join("scan.pdf"),
            [0x25, 0x50, 0x44, 0x46, 0x00, 0xff],
        )
        .unwrap();

        for (subject, relative_path, expected_note) in [
            (
                "Sensitive config",
                ".env.production",
                "sensitive filename or location",
            ),
            (
                "Binary document",
                "scan.pdf",
                "binary or is not valid UTF-8",
            ),
        ] {
            let saved = vault
                .save_with_evidence(
                    &write(
                        subject,
                        "Evidence pointer",
                        None,
                        Some(EvidenceDraft::LocalFile {
                            relative_path: relative_path.into(),
                            expected_sha256: None,
                        }),
                    ),
                    None,
                    0,
                    &project_root,
                )
                .unwrap();
            let view = vault
                .inspect_memory(&saved.memory_id, &project_root, true)
                .unwrap();
            let evidence = &view.evidence[0];
            assert_eq!(evidence.current_status, "verified_unchanged");
            assert!(evidence.expected_sha256.is_some());
            assert!(evidence.content_preview.is_none());
            assert!(
                evidence
                    .preview_note
                    .as_deref()
                    .unwrap()
                    .contains(expected_note)
            );
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn invalid_file_or_event_is_atomic_and_corrections_preserve_history() {
        let (root, project_root, vault) = fixture();
        assert!(
            vault
                .save_with_evidence(
                    &write(
                        "Unsafe",
                        "Outside file",
                        None,
                        Some(EvidenceDraft::LocalFile {
                            relative_path: "../outside.md".into(),
                            expected_sha256: None,
                        }),
                    ),
                    None,
                    0,
                    &project_root,
                )
                .is_err()
        );
        assert!(vault.list_memories(10, 0).unwrap().is_empty());

        let old = vault
            .save_with_evidence(
                &write("Old decision", "January", None, None),
                None,
                0,
                &project_root,
            )
            .unwrap();
        let current = vault
            .save_with_evidence(
                &write(
                    "Current decision",
                    "February",
                    Some(old.memory_id[..8].into()),
                    None,
                ),
                None,
                0,
                &project_root,
            )
            .unwrap();
        assert!(
            vault
                .inspect_memory(&old.memory_id, &project_root, false)
                .is_err()
        );
        assert!(!vault.set_memory_status(&old.memory_id, true).unwrap());
        assert_eq!(vault.list_memories(10, 0).unwrap().len(), 1);
        let active_view = vault
            .inspect_memory(&current.memory_id, &project_root, false)
            .unwrap();
        assert_eq!(active_view.relations[0].relation, "supersedes");
        assert_eq!(active_view.relations[0].related_subject, "Old decision");
        assert!(vault.resolve_memory_id(&current.memory_id[..8]).is_ok());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn captured_event_links_are_validated_and_topic_results_are_deduplicated() {
        let (root, project_root, mut vault) = fixture();
        let event_id = "abcdef0123456789abcdef0123456789".to_owned();
        vault
            .append_capture_batch(
                "fixture-stream",
                "fixture-chat",
                "codex",
                "fixture-fingerprint",
                1,
                &[(
                    event_id.clone(),
                    "assistant".into(),
                    "2026-12-12T12:00:00Z".into(),
                    "The captured deployment decision uses the blue label.".into(),
                    false,
                )],
            )
            .unwrap();
        let captured = vault
            .save_with_evidence(
                &write(
                    "Captured deployment decision",
                    "Use the blue label.",
                    None,
                    Some(EvidenceDraft::CapturedEvent {
                        event_id: event_id.clone(),
                    }),
                ),
                None,
                0,
                &project_root,
            )
            .unwrap();
        let captured_event = vault.recent_captured(1, 160).unwrap().remove(0);
        let resolved_event = vault
            .resolve_event_id(&captured_event.event_id[..8])
            .unwrap();
        assert_eq!(resolved_event, event_id);
        assert!(
            vault
                .read_captured_event(&resolved_event)
                .unwrap()
                .is_some()
        );
        let topic_memory = vault
            .browse_topics(Some("launch"), None, 10)
            .unwrap()
            .into_iter()
            .flat_map(|group| group.memories)
            .find(|memory| memory.memory_id == captured.memory_id)
            .unwrap();
        assert!(
            vault
                .resolve_memory_id(&topic_memory.memory_id[..8])
                .is_ok()
        );
        assert_eq!(
            vault
                .inspect_memory(&topic_memory.memory_id[..8], &project_root, false)
                .unwrap()
                .evidence[0]
                .current_status,
            "captured_event_available"
        );

        assert!(
            vault
                .save_with_evidence(
                    &write(
                        "Missing source",
                        "No event",
                        None,
                        Some(EvidenceDraft::CapturedEvent {
                            event_id: "not-present".into(),
                        }),
                    ),
                    None,
                    0,
                    &project_root,
                )
                .is_err()
        );
        assert_eq!(vault.list_memories(10, 0).unwrap().len(), 1);
        for (subject, summary, keywords) in [
            ("Alpha choice", "Keep the blue label", "launch, project"),
            ("Beta choice", "Keep the green label", "launch;project"),
        ] {
            let mut memory = write(subject, summary, None, None);
            memory.keywords = keywords.into();
            vault
                .save_with_evidence(&memory, None, 0, &project_root)
                .unwrap();
        }
        let groups = vault.browse_topics(None, None, 10).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].memory_count, 3);
        assert!(groups[0].memories.is_empty());
        assert_eq!(
            vault
                .browse_topics(Some("launch"), Some("semantic"), 10)
                .unwrap()[0]
                .memories
                .len(),
            3
        );
        let launch = vault.browse_topics(Some("launch"), None, 10).unwrap();
        let mut seen = BTreeSet::new();
        for memory in launch.iter().flat_map(|group| &group.memories) {
            assert!(seen.insert(memory.memory_id.clone()));
            assert!(vault.resolve_memory_id(&memory.memory_id[..8]).is_ok());
        }
        assert_eq!(seen.len(), 3);
        let _ = fs::remove_dir_all(root);
    }
}
