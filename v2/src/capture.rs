//! Incremental visible-transcript capture from local Codex, Antigravity, Claude Code and Hermes
//! files, plus deterministic idle consolidation (0 LLM tokens).
use crate::crypto::{atomic_write, host_memory_headroom_percent, sha256_str};
use crate::home::{Config, Home, normalize_path_key};
use crate::policy::{check_curated_text, redact_text};
use crate::vault::{CandidateItem, CaptureTurn, Vault};
use crate::{MIN_IDLE_SECONDS, McResult};
use jiff::Timestamp;
use regex::Regex;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CaptureSummary {
    pub rotation_recovered: bool,
    pub pid: u32,
    pub sources_scanned: Vec<String>,
    pub files_seen: usize,
    pub files_deferred: usize,
    pub events_inserted: usize,
    pub projects_touched: usize,
    pub chats_consolidated: usize,
    pub chats_deferred: usize,
    pub proposals_created: usize,
    pub skipped_reasons: BTreeMap<String, usize>,
    pub file_errors: BTreeMap<String, usize>,
    pub turns_examined: usize,
    pub consolidation_errors: usize,
    pub quota_remaining_percent: f64,
    pub checked_at: String,
}

fn structured_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*(?:[-*•]\s*)?(?:\*\*)?(Decision|Architecture|Convention|Rule|Constraint|Requirement|Fix|Root cause|Blocker|Unfinished|Next step|Preference|Fact|Procedure|Lesson)(?:\*\*)?\s*:\s*(.+?)\s*$").unwrap()
    })
}

fn settled_cue_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:we decided|decided to|agreed to|always use|never use|must not|do not edit|do not touch|canonical path|root cause was|fixed by|resolved by|deployed to|selected implementation|pinned to|upgraded to|enabled for|switched to)\b").unwrap()
    })
}

fn fenced_code_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)```.*?```").unwrap())
}

fn boilerplate_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:let me|i will|i'll|sure[,! ]|great[,! ]|okay[,! ]|ok[,! ]|here is|here's|thanks|thank you|hello|hi[,! ]|can you|could you|please\b|should we|what is|how do)").unwrap()
    })
}

/// Deterministically extract screened, high-signal proposals from settled visible turns (0 LLM tokens).
pub fn extract_candidates(
    turns: &[CaptureTurn],
    client: &str,
    max_items: usize,
) -> Vec<CandidateItem> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::<String>::new();

    // Pass 1: explicit structured markers
    for t in turns {
        if out.len() >= max_items {
            break;
        }
        let stripped = fenced_code_re().replace_all(&t.text, " ");
        for line in stripped.lines() {
            if let Some(caps) = structured_line_re().captures(line) {
                let label = caps[1].trim();
                let body = caps[2].trim();
                if body.len() < 20 || body.ends_with('?') {
                    continue;
                }
                let kind = match label.to_lowercase().as_str() {
                    "procedure" | "fix" | "next step" | "unfinished" => "procedural",
                    _ => "semantic",
                };
                let title = short_clause(label, body, 92);
                push_candidate(
                    &mut out,
                    &mut seen,
                    max_items,
                    client,
                    kind,
                    title,
                    body.to_owned(),
                    &t.event_id,
                    &t.observed_at,
                );
            }
        }
    }

    // Pass 2: settled decision/resolution sentences
    if out.len() < max_items {
        for t in turns {
            if out.len() >= max_items {
                break;
            }
            let stripped = fenced_code_re().replace_all(&t.text, " ");
            for raw_line in stripped.lines() {
                let line = raw_line.trim().trim_start_matches(['-', '*', '•', ' ']);
                if !(32..=600).contains(&line.len())
                    || line.ends_with('?')
                    || line.starts_with('{')
                    || line.starts_with('[')
                    || line.starts_with("http")
                    || boilerplate_re().is_match(line)
                {
                    continue;
                }
                if settled_cue_re().is_match(line) {
                    let prefix = if t.role == "user" {
                        "Decision"
                    } else {
                        "Settled"
                    };
                    let title = short_clause(prefix, line, 92);
                    push_candidate(
                        &mut out,
                        &mut seen,
                        max_items,
                        client,
                        "semantic",
                        title,
                        line.to_owned(),
                        &t.event_id,
                        &t.observed_at,
                    );
                }
            }
        }
    }
    out
}

// Capture text is truncated/redacted at 6,000 bytes and every accepted candidate
// needs at least 24 bytes of summary plus a structured label or settled-line text.
// 256 is therefore above the maximum candidates one turn can contribute, while
// still bounding each consolidation transaction independently of page size.
const MAX_CANDIDATES_PER_CYCLE: usize = 256;

fn bounded_candidate_prefix(
    turns: &[CaptureTurn],
    client: &str,
    budget: usize,
) -> (Vec<CandidateItem>, Option<i64>, usize) {
    let mut candidates = Vec::new();
    let mut last_pk = None;
    let mut examined = 0;
    for turn in turns {
        let next = extract_candidates(std::slice::from_ref(turn), client, budget);
        if candidates.len().saturating_add(next.len()) > budget {
            break;
        }
        candidates.extend(next);
        last_pk = Some(turn.pk);
        examined += 1;
    }
    (candidates, last_pk, examined)
}

#[allow(clippy::too_many_arguments)]
fn push_candidate(
    out: &mut Vec<CandidateItem>,
    seen: &mut BTreeSet<String>,
    max_items: usize,
    client: &str,
    kind: &str,
    subj: String,
    summ: String,
    event_id: &str,
    observed_at: &str,
) {
    if out.len() >= max_items {
        return;
    }
    let s_clean: String = subj.split_whitespace().collect::<Vec<_>>().join(" ");
    let b_clean: String = summ.split_whitespace().collect::<Vec<_>>().join(" ");
    if s_clean.len() < 8 || b_clean.len() < 24 {
        return;
    }
    let s_clip: String = s_clean.chars().take(160).collect();
    let b_clip: String = b_clean.chars().take(600).collect();
    let (_, r1) = redact_text(&s_clip, 512);
    let (_, r2) = redact_text(&b_clip, 2048);
    if r1 > 0 || r2 > 0 {
        return;
    }
    if check_curated_text(&s_clip, 512).is_err() || check_curated_text(&b_clip, 2048).is_err() {
        return;
    }
    let key = s_clip.to_lowercase().chars().take(64).collect::<String>();
    if !seen.insert(key) {
        return;
    }
    let kw = extract_keywords(&format!("{s_clip} {b_clip} {client}"));
    out.push(CandidateItem {
        source_event_id: event_id.to_owned(),
        kind: kind.to_owned(),
        subject: s_clip,
        summary: b_clip,
        keywords: kw,
        observed_at: observed_at.to_owned(),
    });
}

fn short_clause(prefix: &str, body: &str, max_len: usize) -> String {
    let clause = body.split(['.', ';', '\n']).next().unwrap_or(body).trim();
    let budget = max_len.saturating_sub(prefix.len() + 2).max(16);
    let clipped: String = if clause.chars().count() > budget {
        let mut s: String = clause.chars().take(budget.saturating_sub(3)).collect();
        s.push_str("...");
        s
    } else {
        clause.to_owned()
    };
    format!("{prefix}: {clipped}")
}

fn extract_keywords(text: &str) -> String {
    const STOP: &[&str] = &[
        "about", "after", "again", "always", "because", "before", "being", "between", "could",
        "every", "first", "from", "have", "into", "just", "like", "make", "more", "most", "must",
        "need", "only", "other", "over", "same", "should", "some", "such", "than", "that", "their",
        "them", "then", "there", "these", "they", "this", "those", "through", "under", "using",
        "very", "want", "were", "what", "when", "where", "which", "while", "will", "with",
        "without", "would",
    ];
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for tok in text
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
    {
        let t = tok.trim_matches(['_', '-']);
        if t.len() < 4 || t.chars().all(|c| c.is_ascii_digit()) || STOP.contains(&t) {
            continue;
        }
        if seen.insert(t.to_owned()) {
            out.push(t.to_owned());
            if out.len() >= 8 {
                break;
            }
        }
    }
    out.join(", ")
}

/// Run one compact multi-AI capture + 24h idle consolidation pass across detected local AI homes.
pub fn run_capture_and_consolidation(
    home: &Home,
    cfg: &mut Config,
    max_files_per_source: usize,
    now_epoch: Option<f64>,
) -> McResult<CaptureSummary> {
    let mut summary = CaptureSummary {
        rotation_recovered: recover_rotation_state(home)?,
        pid: std::process::id(),
        checked_at: crate::utc_now(),
        quota_remaining_percent: read_effective_quota(home),
        ..Default::default()
    };
    let mut touched_projects = BTreeSet::<PathBuf>::new();
    let user_home = dirs::home_dir().unwrap_or_default();

    // 1) Codex rollouts (~/.codex/sessions, ~/.codex/archived_sessions)
    let codex_home = user_home.join(".codex");
    if codex_home.is_dir() {
        summary.sources_scanned.push("codex".into());
        let (files, discovery_errors, deferred) = collect_rotated_jsonl(
            home,
            "codex",
            &[
                codex_home.join("sessions"),
                codex_home.join("archived_sessions"),
            ],
            "rollout-",
            max_files_per_source,
        )?;
        summary.files_deferred += deferred;
        if discovery_errors > 0 {
            summary
                .file_errors
                .insert("codex_scan".into(), discovery_errors);
        }
        summary.files_seen += files.len();
        for f in files {
            match ingest_codex_file(home, cfg, &f) {
                Ok((ins, proj)) => {
                    summary.events_inserted += ins;
                    if let Some(p) = proj {
                        touched_projects.insert(p);
                    }
                }
                Err(_) => *summary.file_errors.entry("codex".into()).or_default() += 1,
            }
        }
    }

    // 2) Antigravity transcripts (standard ~/.gemini/antigravity + EasyCLIProxyAPI bridge)
    let ag_homes = discover_antigravity_homes(&user_home);
    if !ag_homes.is_empty() {
        summary.sources_scanned.push("antigravity".into());
        let (ag_files, deferred) =
            discover_antigravity_transcripts(home, &ag_homes, max_files_per_source)?;
        summary.files_deferred += deferred;
        summary.files_seen += ag_files.len();
        for (path, cid, cwd) in ag_files {
            match ingest_antigravity_file(home, cfg, &path, &cid, &cwd) {
                Ok((ins, proj)) => {
                    summary.events_inserted += ins;
                    if let Some(p) = proj {
                        touched_projects.insert(p);
                    }
                }
                Err(_) => *summary.file_errors.entry("antigravity".into()).or_default() += 1,
            }
        }
    }

    // 3) Claude Code (~/.claude/projects)
    let cc_projects = user_home.join(".claude").join("projects");
    if cc_projects.is_dir() {
        summary.sources_scanned.push("claude".into());
        let (files, discovery_errors, deferred) =
            collect_rotated_jsonl(home, "claude", &[cc_projects], "", max_files_per_source)?;
        summary.files_deferred += deferred;
        if discovery_errors > 0 {
            summary
                .file_errors
                .insert("claude_scan".into(), discovery_errors);
        }
        summary.files_seen += files.len();
        for f in files {
            match ingest_claude_file(home, cfg, &f) {
                Ok((ins, proj)) => {
                    summary.events_inserted += ins;
                    if let Some(p) = proj {
                        touched_projects.insert(p);
                    }
                }
                Err(_) => *summary.file_errors.entry("claude".into()).or_default() += 1,
            }
        }
    }

    // 4) Hermes Agent (~/.hermes/sessions)
    let hermes_sessions = user_home.join(".hermes").join("sessions");
    if hermes_sessions.is_dir() {
        summary.sources_scanned.push("hermes".into());
        let (files, discovery_errors, deferred) =
            collect_rotated_jsonl(home, "hermes", &[hermes_sessions], "", max_files_per_source)?;
        summary.files_deferred += deferred;
        if discovery_errors > 0 {
            summary
                .file_errors
                .insert("hermes_scan".into(), discovery_errors);
        }
        summary.files_seen += files.len();
        for f in files {
            match ingest_generic_jsonl(home, cfg, &f, "hermes") {
                Ok((ins, proj)) => {
                    summary.events_inserted += ins;
                    if let Some(p) = proj {
                        touched_projects.insert(p);
                    }
                }
                Err(_) => *summary.file_errors.entry("hermes".into()).or_default() += 1,
            }
        }
    }

    summary.projects_touched = touched_projects.len();

    // 5) Delayed 24h idle consolidation across registered projects
    let clock = now_epoch.unwrap_or_else(|| Timestamp::now().as_microsecond() as f64 / 1_000_000.0);
    let quota = read_effective_quota(home);
    summary.quota_remaining_percent = quota;
    let idle_secs = cfg
        .consolidation_idle_hours
        .saturating_mul(3600)
        .max(MIN_IDLE_SECONDS);
    let project_list: Vec<_> = cfg.projects.values().cloned().collect();
    let project_list = rotate_items(
        home,
        "consolidation-projects",
        project_list,
        |entry| entry.slug.clone(),
        usize::MAX,
    )?;
    let mut evaluated = 0usize;
    let mut last_project = None;
    for proj in project_list {
        if !proj.consolidation_enabled || evaluated >= 8 {
            continue;
        }
        let proj_path = PathBuf::from(&proj.path);
        if !proj_path.is_dir() {
            continue;
        }
        let (vdir, scope) = home.vault_dir_for_entry(&proj);
        if !vdir.join("vault.sqlite3").is_file() {
            continue;
        }
        let Ok(mut vault) = Vault::open(vdir, scope) else {
            summary.consolidation_errors += 1;
            continue;
        };
        let idle_list =
            match vault.eligible_idle_chats(idle_secs, clock, 10, proj.disable_on_external_context)
            {
                Ok(chats) => chats,
                Err(_) => {
                    summary.consolidation_errors += 1;
                    continue;
                }
            };
        if idle_list.is_empty() {
            continue;
        }
        let watermarks = match vault.consolidation_watermarks() {
            Ok(watermarks) => watermarks,
            Err(_) => {
                summary.consolidation_errors += 1;
                continue;
            }
        };
        let mut attempted_chats = 0usize;
        for chat in &idle_list {
            if evaluated >= 8 {
                break;
            }
            attempted_chats += 1;
            let watermark_key = (chat.client.clone(), chat.chat_id.clone());
            let done_pk = watermarks.get(&watermark_key).copied().unwrap_or(0);
            if chat.max_pk <= done_pk {
                continue;
            }
            let turns = match vault.chat_turns(&chat.client, &chat.chat_id, done_pk, 40) {
                Ok(turns) => turns,
                Err(_) => {
                    summary.consolidation_errors += 1;
                    continue;
                }
            };
            if turns.is_empty() {
                summary
                    .skipped_reasons
                    .entry("no_unexamined_turns".into())
                    .and_modify(|n| *n += 1)
                    .or_insert(1);
                continue;
            }
            // Build a complete-turn prefix under a hard candidate budget. Never
            // checkpoint a turn whose later candidate lines did not fit this pass.
            let (cands, last_examined, examined) =
                bounded_candidate_prefix(&turns, &chat.client, MAX_CANDIDATES_PER_CYCLE);
            let Some(last_examined) = last_examined else {
                summary
                    .skipped_reasons
                    .entry("turn_exceeds_candidate_budget".into())
                    .and_modify(|n| *n += 1)
                    .or_insert(1);
                continue;
            };
            summary.turns_examined += examined;
            evaluated += 1;
            last_project = Some(proj.slug.clone());
            match vault.propose_consolidation(
                &chat.chat_id,
                &chat.client,
                last_examined,
                &chat.last_activity_at,
                chat.external_context,
                proj.disable_on_external_context,
                quota,
                clock,
                &cands,
            ) {
                Ok(rec) => {
                    if rec.eligible {
                        summary.chats_consolidated += 1;
                        summary.proposals_created += rec.created;
                    } else {
                        *summary.skipped_reasons.entry(rec.reason).or_insert(0) += 1;
                    }
                }
                Err(_) => summary.consolidation_errors += 1,
            }
        }
        summary.chats_deferred += idle_list.len().saturating_sub(attempted_chats);
    }

    if let Some(project_slug) = last_project {
        set_rotation_cursor(home, "consolidation-projects", &project_slug)?;
    }

    Ok(summary)
}

pub fn read_effective_quota(home: &Home) -> f64 {
    let mut min_pct = host_memory_headroom_percent();
    let qfile = home.state_dir().join("quota.json");
    if let Ok(raw) = fs::read_to_string(&qfile)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && let (Some(obs), Some(windows)) = (
            val.get("observed_at").and_then(Value::as_f64),
            val.get("remaining_percent_by_window")
                .and_then(Value::as_object),
        )
    {
        let now = Timestamp::now().as_microsecond() as f64 / 1_000_000.0;
        if (0.0..=60.0).contains(&(now - obs)) {
            for v in windows.values().filter_map(Value::as_f64) {
                if (0.0..=100.0).contains(&v) {
                    min_pct = min_pct.min(v);
                }
            }
        }
    }
    min_pct
}

#[derive(Default, Serialize, Deserialize)]
struct RotationState {
    cursors: BTreeMap<String, String>,
}

fn rotation_state_path(home: &Home) -> PathBuf {
    home.state_dir().join("capture-rotation.json")
}

fn recover_rotation_state(home: &Home) -> McResult<bool> {
    let path = rotation_state_path(home);
    if !path.try_exists()? {
        return Ok(false);
    }
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_file() || metadata.len() > 65536 {
        return Err("unexpected scan cursor file".into());
    }
    let bytes = fs::read(&path)?;
    if let Ok(state) = serde_json::from_slice::<RotationState>(&bytes)
        && state
            .cursors
            .values()
            .all(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Ok(false);
    }
    let backup = path.with_extension(format!("{}.invalid", uuid::Uuid::new_v4()));
    fs::rename(&path, backup)?;
    atomic_write(&path, &serde_json::to_vec(&RotationState::default())?)?;
    Ok(true)
}

fn load_rotation_state(home: &Home) -> McResult<RotationState> {
    let path = rotation_state_path(home);
    if !path.try_exists()? {
        return Ok(RotationState::default());
    }
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn set_rotation_cursor(home: &Home, source: &str, value: &str) -> McResult<()> {
    let mut state = load_rotation_state(home)?;
    state.cursors.insert(source.to_owned(), sha256_str(value));
    let bytes = serde_json::to_vec(&state)?;
    atomic_write(&rotation_state_path(home), &bytes)
}

fn rotate_items<T: Clone>(
    home: &Home,
    source: &str,
    items: Vec<T>,
    key: impl Fn(&T) -> String,
    limit: usize,
) -> McResult<Vec<T>> {
    if items.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    let mut state = load_rotation_state(home)?;
    let previous = state.cursors.get(source);
    let start = previous
        .and_then(|cursor| {
            items
                .iter()
                .position(|item| sha256_str(&key(item)) == *cursor)
        })
        .map_or(0, |index| (index + 1) % items.len());
    let count = limit.min(items.len());
    let selected: Vec<_> = (0..count)
        .map(|offset| items[(start + offset) % items.len()].clone())
        .collect();
    if let Some(last) = selected.last() {
        state
            .cursors
            .insert(source.to_owned(), sha256_str(&key(last)));
        atomic_write(&rotation_state_path(home), &serde_json::to_vec(&state)?)?;
    }
    Ok(selected)
}

fn collect_rotated_jsonl(
    home: &Home,
    source: &str,
    roots: &[PathBuf],
    prefix: &str,
    max_files: usize,
) -> McResult<(Vec<PathBuf>, usize, usize)> {
    let mut items = Vec::<PathBuf>::new();
    let mut discovery_errors = 0;
    for root in roots {
        if root.is_dir() {
            discovery_errors += walk_jsonl(root, prefix, &mut items, 0);
        }
    }
    items.sort_by_key(|path| normalize_path_key(path));
    let deferred = items.len().saturating_sub(max_files);
    let selected = rotate_items(
        home,
        &format!("files-{source}"),
        items,
        |path| normalize_path_key(path),
        max_files,
    )?;
    Ok((selected, discovery_errors, deferred))
}

fn walk_jsonl(dir: &Path, prefix: &str, out: &mut Vec<PathBuf>, depth: usize) -> usize {
    if depth > 6 {
        return 0;
    }
    let rd = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return 1,
    };
    let mut errors = 0;
    for entry in rd {
        let path = match entry {
            Ok(entry) => entry.path(),
            Err(_) => {
                errors += 1;
                continue;
            }
        };
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => {
                errors += 1;
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            errors += walk_jsonl(&path, prefix, out, depth + 1);
        } else if meta.is_file() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name.ends_with(".jsonl") && (prefix.is_empty() || name.starts_with(prefix)) {
                out.push(path);
            }
        }
    }
    errors
}

const MAX_TRANSCRIPT_LINE: u64 = 8 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 2 * 1024 * 1024;

fn complete_line(
    reader: &mut (impl BufRead + Seek),
    buffer: &mut Vec<u8>,
) -> std::io::Result<usize> {
    let start = reader.stream_position()?;
    buffer.clear();
    let count = reader
        .by_ref()
        .take(MAX_TRANSCRIPT_LINE)
        .read_until(b'\n', buffer)?;
    if count == 0 || buffer.ends_with(b"\n") {
        return Ok(count);
    }
    if count as u64 == MAX_TRANSCRIPT_LINE {
        buffer.clear();
        loop {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                break;
            }
            if let Some(index) = available.iter().position(|byte| *byte == b'\n') {
                reader.consume(index + 1);
                return Ok(count);
            }
            let length = available.len();
            reader.consume(length);
        }
    }
    reader.seek(SeekFrom::Start(start))?;
    Ok(0)
}

fn transcript_header(reader: &mut BufReader<File>) -> McResult<Option<String>> {
    let mut bytes = Vec::new();
    if complete_line(reader, &mut bytes)? == 0 {
        return Ok(None);
    }
    if bytes.is_empty() {
        return Err("transcript header exceeds 8 MiB".into());
    }
    Ok(Some(String::from_utf8(bytes)?))
}

fn ingest_codex_file(
    home: &Home,
    cfg: &mut Config,
    path: &Path,
) -> McResult<(usize, Option<PathBuf>)> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let Some(first) = transcript_header(&mut reader)? else {
        return Ok((0, None));
    };
    let meta: Value = serde_json::from_str(&first)?;
    if meta.get("type").and_then(Value::as_str) != Some("session_meta") {
        return Ok((0, None));
    }
    let payload = &meta["payload"];
    let chat_id = payload["id"].as_str().unwrap_or("").to_owned();
    let cwd = payload["cwd"].as_str().unwrap_or("");
    if chat_id.is_empty() || cwd.is_empty() || !is_in_configured_workspace(cwd, cfg) {
        return Ok((0, None));
    }
    let proj_root = home.resolve_project_root(Path::new(cwd), cfg)?;
    let entry = home.ensure_project_registered(cfg, &proj_root, None)?;
    if !entry.capture_enabled {
        return Ok((0, None));
    }
    let (vdir, scope) = home.vault_dir_for_entry(&entry);
    let mut vault = Vault::open(vdir, scope)?;
    let stream_id = sha256_str(&format!("codex-v2\0{}", normalize_path_key(path)));
    let fp = sha256_str(&first);
    let offset = match vault.stream_offset(&stream_id)? {
        Some((old_fp, off)) if old_fp == fp => off,
        _ => 0,
    };
    let file_len = fs::metadata(path)?.len() as i64;
    if offset >= file_len {
        return Ok((0, None));
    }
    reader.seek(SeekFrom::Start(offset as u64))?;
    let mut events = Vec::new();
    let mut buf = Vec::new();
    let mut bytes_read = 0usize;
    loop {
        let pos = reader.stream_position()?;
        let n = complete_line(&mut reader, &mut buf)?;
        if n == 0 {
            break;
        }
        bytes_read += n;
        if let Ok(row) = serde_json::from_slice::<Value>(&buf) {
            extract_codex_visible(&row, &stream_id, pos, &mut events);
        }
        if bytes_read >= MAX_BATCH_BYTES || events.len() >= 120 {
            break;
        }
    }
    let end_offset = reader.stream_position()? as i64;
    let ins =
        vault.append_capture_batch(&stream_id, &chat_id, "codex", &fp, end_offset, &events)?;
    Ok((ins, if ins > 0 { Some(proj_root) } else { None }))
}

const INJECTED_USER_XML_TAGS: &[&str] = &[
    "environment_context",
    "INSTRUCTIONS",
    "AGENTS.md instructions",
    "skill",
    "permissions instructions",
    "collaboration_mode",
    "user_instructions",
    "recommended_plugins",
    "SYSTEM_MESSAGE",
    "subagent_notification",
    "turn_aborted",
    "CONTEXT_SUMMARY",
];

/// Strip host-injected XML framing blocks that begin at line start in user turns.
/// Preserves inline prose mentions (e.g. `why does <skill> appear?`) and assistant replies.
fn strip_injected_xml_boilerplate(text: &str) -> String {
    let mut current = text.to_owned();
    loop {
        let mut changed = false;
        let mut next = String::with_capacity(current.len());
        let mut pos = 0usize;
        while pos < current.len() {
            let at_line_start = pos == 0 || current.as_bytes()[pos - 1] == b'\n';
            if at_line_start {
                let tail = &current[pos..];
                let ws_len = tail
                    .bytes()
                    .take_while(|b| *b == b' ' || *b == b'\t')
                    .count();
                let after_ws = &tail[ws_len..];
                // Strip leading `# AGENTS.md instructions for ...` heading immediately before `<INSTRUCTIONS>`.
                if let Some(after_heading) = after_ws.strip_prefix("# AGENTS.md instructions")
                    && let Some(nl) = after_heading.find('\n')
                    && after_heading[nl + 1..]
                        .trim_start()
                        .starts_with("<INSTRUCTIONS")
                    && after_heading[nl + 1..].contains("</INSTRUCTIONS>")
                {
                    pos += ws_len + "# AGENTS.md instructions".len() + nl + 1;
                    changed = true;
                    continue;
                }
                let mut matched_end = None;
                for tag in INJECTED_USER_XML_TAGS {
                    let open_prefix = format!("<{tag}");
                    if let Some(after_name) = after_ws.strip_prefix(&open_prefix)
                        && let Some(first_ch) = after_name.as_bytes().first().copied()
                        && matches!(first_ch, b'>' | b' ' | b'\t' | b'\r' | b'\n')
                        && let Some(open_gt) = after_name.find('>')
                    {
                        let body_start = pos + ws_len + open_prefix.len() + open_gt + 1;
                        let close_tag = format!("</{tag}>");
                        if let Some(close_rel) = current[body_start..].find(&close_tag) {
                            let mut end = body_start + close_rel + close_tag.len();
                            if current[end..].starts_with("\r\n") {
                                end += 2;
                            } else if current[end..].starts_with('\n') {
                                end += 1;
                            }
                            matched_end = Some(end);
                            break;
                        }
                    }
                }
                if let Some(end) = matched_end {
                    pos = end;
                    changed = true;
                    continue;
                }
            }
            let ch = current[pos..].chars().next().unwrap();
            next.push(ch);
            pos += ch.len_utf8();
        }
        current = next;
        if !changed {
            break;
        }
    }
    current.trim().to_owned()
}

/// Strictly capture ONLY visible user/assistant turns + tiny tool-call name metadata (never raw tool dumps!).
fn extract_codex_visible(
    row: &Value,
    stream_id: &str,
    pos: u64,
    out: &mut Vec<(String, String, String, String, bool)>,
) {
    if row.get("type").and_then(Value::as_str) != Some("response_item") {
        return;
    }
    let Some(ts) = row.get("timestamp").and_then(Value::as_str) else {
        return;
    };
    let payload = &row["payload"];
    let subtype = payload.get("type").and_then(Value::as_str).unwrap_or("");
    if subtype == "message" {
        let role = payload.get("role").and_then(Value::as_str).unwrap_or("");
        if role != "user" && role != "assistant" {
            return;
        }
        if let Some(arr) = payload.get("content").and_then(Value::as_array) {
            for (idx, block) in arr.iter().enumerate() {
                let bt = block.get("type").and_then(Value::as_str).unwrap_or("");
                if matches!(bt, "input_text" | "output_text" | "text")
                    && let Some(text) = block.get("text").and_then(Value::as_str)
                {
                    let cleaned = if role == "user" {
                        strip_injected_xml_boilerplate(text)
                    } else {
                        text.to_owned()
                    };
                    if !cleaned.trim().is_empty() {
                        let eid = sha256_str(&format!("{stream_id}:{pos}:{idx}"));
                        out.push((eid, role.to_owned(), ts.to_owned(), cleaned, false));
                    }
                }
            }
        }
    } else if matches!(
        subtype,
        "function_call" | "custom_tool_call" | "web_search_call"
    ) {
        let name = payload
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(subtype);
        let ext = is_external_tool_name(name);
        if ext {
            let eid = sha256_str(&format!("{stream_id}:{pos}:tool"));
            out.push((
                eid,
                "tool_meta".into(),
                ts.to_owned(),
                format!("tool:{name}"),
                true,
            ));
        }
    }
}

fn is_external_tool_name(name: &str) -> bool {
    let low = name.to_lowercase();
    low.contains("web_search")
        || low.contains("search_web")
        || low.contains("read_url")
        || low.contains("fetch_url")
}

fn discover_antigravity_homes(user_home: &Path) -> Vec<PathBuf> {
    let mut homes = BTreeMap::<String, PathBuf>::new();
    if let Ok(path) = std::env::var("MEMORYCORE_ANTIGRAVITY_HOME") {
        add_antigravity_home(&mut homes, PathBuf::from(path));
    }
    let std_ag = user_home.join(".gemini").join("antigravity");
    add_antigravity_home(&mut homes, std_ag);

    if let Ok(path) = std::env::var("EASYCLIPROXYAPI_HOME") {
        discover_proxy_antigravity_homes(&mut homes, Path::new(&path));
    }

    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let packages = PathBuf::from(local_app).join("Packages");
        if let Ok(entries) = fs::read_dir(packages) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_symlink()) {
                    continue;
                }
                let package = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if package.starts_with("openai.codex_") {
                    let proxy_root = entry
                        .path()
                        .join("LocalCache")
                        .join("Local")
                        .join("Programs")
                        .join("EasyCLIProxyAPI");
                    discover_proxy_antigravity_homes(&mut homes, &proxy_root);
                }
            }
        }
    }
    homes.into_values().collect()
}

fn add_antigravity_home(homes: &mut BTreeMap<String, PathBuf>, path: PathBuf) {
    if path.join("conversation_summaries.db").is_file() {
        homes.entry(normalize_path_key(&path)).or_insert(path);
    }
}

fn discover_proxy_antigravity_homes(homes: &mut BTreeMap<String, PathBuf>, proxy_root: &Path) {
    if !proxy_root.is_dir() {
        return;
    }
    let Ok(installs) = fs::read_dir(proxy_root) else {
        return;
    };
    for install in installs.flatten() {
        if install.file_type().is_ok_and(|kind| kind.is_symlink()) {
            continue;
        }
        let candidate = install
            .path()
            .join("antigravity-bridge")
            .join("profile")
            .join("gemini")
            .join("ecpa-antigravity");
        add_antigravity_home(homes, candidate);
    }
}

type AntigravityTranscript = (PathBuf, String, String);

fn discover_antigravity_transcripts(
    home: &Home,
    ag_homes: &[PathBuf],
    max_files: usize,
) -> McResult<(Vec<AntigravityTranscript>, usize)> {
    let mut conv_ws: BTreeMap<String, String> = BTreeMap::new();
    let mut items: Vec<(u128, PathBuf, String, String)> = Vec::new();
    let mut seen_paths = BTreeSet::new();

    for root in ag_homes {
        let db = root.join("conversation_summaries.db");
        if let Ok(conn) = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY)
            && let Ok(mut stmt) =
                conn.prepare("SELECT conversation_id, workspace_uris FROM conversation_summaries")
            && let Ok(rows) =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        {
            for (cid, uris_raw) in rows.flatten() {
                if let Ok(arr) = serde_json::from_str::<Vec<String>>(&uris_raw)
                    && let Some(first) = arr.first()
                    && let Some(local) = file_uri_to_path(first)
                {
                    conv_ws.insert(cid, local);
                }
            }
        }
        let brain = root.join("brain");
        if let Ok(rd) = fs::read_dir(&brain) {
            for entry in rd.flatten() {
                let cid = entry.file_name().to_string_lossy().into_owned();
                let log = entry
                    .path()
                    .join(".system_generated")
                    .join("logs")
                    .join("transcript.jsonl");
                if !log.is_file() {
                    continue;
                }
                let Some(cwd) = conv_ws.get(&cid).cloned() else {
                    continue;
                };
                let key = normalize_path_key(&log);
                if !seen_paths.insert(key) {
                    continue;
                }
                let mtime = fs::metadata(&log)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                items.push((mtime, log, cid, cwd));
            }
        }
    }
    items.sort_by_key(|(mtime, path, _, _)| (*mtime, normalize_path_key(path)));
    let deferred = items.len().saturating_sub(max_files);
    let items = rotate_items(
        home,
        "files-antigravity",
        items,
        |(_, path, _, _)| normalize_path_key(path),
        max_files,
    )?;
    let files = items
        .into_iter()
        .map(|(_, path, client, workspace)| (path, client, workspace))
        .collect();
    Ok((files, deferred))
}

fn ingest_antigravity_file(
    home: &Home,
    cfg: &mut Config,
    path: &Path,
    cid: &str,
    cwd: &str,
) -> McResult<(usize, Option<PathBuf>)> {
    if !is_in_configured_workspace(cwd, cfg) {
        return Ok((0, None));
    }
    let proj_root = home.resolve_project_root(Path::new(cwd), cfg)?;
    let entry = home.ensure_project_registered(cfg, &proj_root, None)?;
    if !entry.capture_enabled {
        return Ok((0, None));
    }
    let (vdir, scope) = home.vault_dir_for_entry(&entry);
    let mut vault = Vault::open(vdir, scope)?;
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let Some(first) = transcript_header(&mut reader)? else {
        return Ok((0, None));
    };
    let fp = sha256_str(&first);
    let stream_id = sha256_str(&format!("ag-v2\0{cid}"));
    let chat_id = format!(
        "ag-{}",
        cid.chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(48)
            .collect::<String>()
    );
    let offset = match vault.stream_offset(&stream_id)? {
        Some((old_fp, off)) if old_fp == fp => off,
        _ => 0,
    };
    let file_len = fs::metadata(path)?.len() as i64;
    if offset >= file_len {
        return Ok((0, None));
    }
    reader.seek(SeekFrom::Start(offset as u64))?;
    let mut events = Vec::new();
    let mut buf = Vec::new();
    let mut bytes_read = 0usize;
    loop {
        let pos = reader.stream_position()?;
        let n = complete_line(&mut reader, &mut buf)?;
        if n == 0 {
            break;
        }
        bytes_read += n;
        if let Ok(row) = serde_json::from_slice::<Value>(&buf)
            && let Some(ts) = row.get("created_at").and_then(Value::as_str)
        {
            let kind = row.get("type").and_then(Value::as_str).unwrap_or("");
            let src = row.get("source").and_then(Value::as_str).unwrap_or("");
            if kind == "USER_INPUT" && src == "USER_EXPLICIT" {
                if let Some(txt) = row.get("content").and_then(Value::as_str) {
                    let cleaned = strip_injected_xml_boilerplate(txt);
                    if !cleaned.is_empty() {
                        let eid = sha256_str(&format!("{stream_id}:{pos}:u"));
                        events.push((eid, "user".into(), ts.to_owned(), cleaned, false));
                    }
                }
            } else if kind == "PLANNER_RESPONSE" && src == "MODEL" {
                let mut ext = false;
                if let Some(calls) = row.get("tool_calls").and_then(Value::as_array) {
                    for tc in calls {
                        if let Some(name) = tc.get("name").and_then(Value::as_str)
                            && is_external_tool_name(name)
                        {
                            ext = true;
                        }
                    }
                }
                if let Some(txt) = row.get("content").and_then(Value::as_str)
                    && !txt.trim().is_empty()
                {
                    let eid = sha256_str(&format!("{stream_id}:{pos}:a"));
                    events.push((eid, "assistant".into(), ts.to_owned(), txt.to_owned(), ext));
                } else if ext {
                    let eid = sha256_str(&format!("{stream_id}:{pos}:ext"));
                    events.push((
                        eid,
                        "tool_meta".into(),
                        ts.to_owned(),
                        "tool:external_web".into(),
                        true,
                    ));
                }
            }
        }
        if bytes_read >= MAX_BATCH_BYTES || events.len() >= 120 {
            break;
        }
    }
    let end_offset = reader.stream_position()? as i64;
    let ins = vault.append_capture_batch(
        &stream_id,
        &chat_id,
        "antigravity",
        &fp,
        end_offset,
        &events,
    )?;
    Ok((ins, if ins > 0 { Some(proj_root) } else { None }))
}

fn ingest_claude_file(
    home: &Home,
    cfg: &mut Config,
    path: &Path,
) -> McResult<(usize, Option<PathBuf>)> {
    ingest_generic_jsonl(home, cfg, path, "claude")
}

fn ingest_generic_jsonl(
    home: &Home,
    cfg: &mut Config,
    path: &Path,
    client: &str,
) -> McResult<(usize, Option<PathBuf>)> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let Some(first) = transcript_header(&mut reader)? else {
        return Ok((0, None));
    };
    let fp = sha256_str(&first);
    let mut cwd = String::new();
    let mut sid = String::new();
    if let Ok(v) = serde_json::from_str::<Value>(&first) {
        if let Some(c) = v.get("cwd").and_then(Value::as_str) {
            cwd = c.to_owned();
        }
        if let Some(s) = v
            .get("sessionId")
            .or_else(|| v.get("session_id"))
            .and_then(Value::as_str)
        {
            sid = s.to_owned();
        }
    }
    if cwd.is_empty() || !is_in_configured_workspace(&cwd, cfg) {
        return Ok((0, None));
    }
    let proj_root = home.resolve_project_root(Path::new(&cwd), cfg)?;
    let entry = home.ensure_project_registered(cfg, &proj_root, None)?;
    if !entry.capture_enabled {
        return Ok((0, None));
    }
    let (vdir, scope) = home.vault_dir_for_entry(&entry);
    let mut vault = Vault::open(vdir, scope)?;
    let stream_id = sha256_str(&format!("{client}-v2\0{}", normalize_path_key(path)));
    let chat_id = format!(
        "{}-{}",
        client.chars().take(3).collect::<String>(),
        if sid.is_empty() {
            &stream_id[..16]
        } else {
            &sid[..sid.floor_char_boundary(48)]
        }
    );
    let offset = match vault.stream_offset(&stream_id)? {
        Some((old_fp, off)) if old_fp == fp => off,
        _ => 0,
    };
    let file_len = fs::metadata(path)?.len() as i64;
    if offset >= file_len {
        return Ok((0, None));
    }
    reader.seek(SeekFrom::Start(offset as u64))?;
    let mut events = Vec::new();
    let mut buf = Vec::new();
    let mut bytes_read = 0usize;
    loop {
        let pos = reader.stream_position()?;
        let count = complete_line(&mut reader, &mut buf)?;
        if count == 0 {
            break;
        }
        bytes_read += count;
        if let Ok(row) = serde_json::from_slice::<Value>(&buf) {
            let role = row
                .get("type")
                .or_else(|| row.get("role"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let ts = row
                .get("timestamp")
                .or_else(|| row.get("created_at"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if matches!(role, "user" | "assistant") && !ts.is_empty() {
                let raw = extract_text_field(&row);
                let text = if role == "user" {
                    strip_injected_xml_boilerplate(&raw)
                } else {
                    raw
                };
                if !text.trim().is_empty() {
                    let eid = sha256_str(&format!("{stream_id}:{pos}"));
                    events.push((eid, role.to_owned(), ts.to_owned(), text, false));
                }
            }
        }
        if bytes_read >= MAX_BATCH_BYTES || events.len() >= 120 {
            break;
        }
    }
    let end_offset = reader.stream_position()? as i64;
    let ins = vault.append_capture_batch(&stream_id, &chat_id, client, &fp, end_offset, &events)?;
    Ok((ins, if ins > 0 { Some(proj_root) } else { None }))
}

fn extract_text_field(row: &Value) -> String {
    if let Some(s) = row.get("content").and_then(Value::as_str) {
        return s.to_owned();
    }
    if let Some(msg) = row.get("message") {
        if let Some(s) = msg.get("content").and_then(Value::as_str) {
            return s.to_owned();
        }
        if let Some(arr) = msg.get("content").and_then(Value::as_array) {
            let parts: Vec<&str> = arr
                .iter()
                .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|b| b.get("text").and_then(Value::as_str))
                .collect();
            return parts.join("\n");
        }
    }
    String::new()
}

fn is_in_configured_workspace(cwd: &str, cfg: &Config) -> bool {
    let path = Path::new(cwd);
    if !path.is_absolute() || !path.is_dir() {
        return false;
    }
    let Ok(resolved) = path.canonicalize() else {
        return false;
    };
    let norm = normalize_path_key(&resolved);
    cfg.workspaces.iter().any(|workspace| {
        let Ok(root) = Path::new(workspace).canonicalize() else {
            return false;
        };
        let base = normalize_path_key(&root);
        !base.is_empty()
            && (norm.starts_with(&format!("{base}\\")) || norm.starts_with(&format!("{base}/")))
    })
}

fn file_uri_to_path(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("file://")?;
    let path = rest.strip_prefix("localhost").unwrap_or(rest);
    let decoded = percent_decode(path);
    #[cfg(windows)]
    let decoded = if decoded.len() > 2 && decoded.starts_with('/') && decoded.as_bytes()[2] == b':'
    {
        decoded[1..].replace('/', "\\")
    } else {
        decoded
    };
    Some(decoded)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(b) = u8::from_str_radix(hex_str, 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_recovery_preserves_corruption_and_only_resets_scan_order() {
        let home = Home {
            root: std::env::temp_dir().join(uuid::Uuid::new_v4().to_string()),
        };
        fs::create_dir_all(home.state_dir()).unwrap();
        let path = rotation_state_path(&home);
        assert!(!recover_rotation_state(&home).unwrap());
        for bytes in [
            vec![0; 273],
            b"{\"cursors\":{\"files-codex\":\"bad\"}}".to_vec(),
        ] {
            fs::write(&path, &bytes).unwrap();
            assert!(recover_rotation_state(&home).unwrap());
            assert!(
                fs::read_dir(home.state_dir())
                    .unwrap()
                    .flatten()
                    .any(|item| {
                        item.path()
                            .extension()
                            .is_some_and(|suffix| suffix == "invalid")
                            && fs::read(item.path()).unwrap() == bytes
                    })
            );
            assert!(load_rotation_state(&home).unwrap().cursors.is_empty());
            set_rotation_cursor(&home, "files-codex", "one").unwrap();
            assert!(!recover_rotation_state(&home).unwrap());
            assert_eq!(
                load_rotation_state(&home).unwrap().cursors["files-codex"],
                sha256_str("one")
            );
        }
        assert!(!home.root.join("vaults").exists());
    }

    #[test]
    fn candidate_budget_checkpoints_only_complete_turns_and_keeps_all_candidates_in_turn() {
        let mk_turn = |pk: i64, count: usize| {
            CaptureTurn {
            pk,
            event_id: format!("event-{pk}"),
            role: "user".into(),
            observed_at: "2026-11-20T00:00:00Z".into(),
            text: (0..count).map(|i| format!(
                "Decision: Selected synthetic option {pk}-{i} retains its complete source line for review."
            )).collect::<Vec<_>>().join("\n"),
        }
        };
        let crowded = mk_turn(1, 12);
        let all = extract_candidates(std::slice::from_ref(&crowded), "codex", 256);
        assert_eq!(
            all.len(),
            12,
            "a multi-candidate turn must not be clipped to the former five-item limit"
        );

        let page: Vec<_> = (1..=40).map(|pk| mk_turn(pk, 40)).collect();
        let (_candidates, watermark, examined) = bounded_candidate_prefix(&page, "codex", 256);
        assert_eq!(examined, 6);
        assert_eq!(watermark, Some(6));
        assert_eq!(
            page.iter()
                .filter(|turn| turn.pk > watermark.unwrap())
                .count(),
            34
        );
    }

    #[test]
    fn rotated_file_selection_reaches_the_complete_backlog() {
        let root =
            std::env::temp_dir().join(format!("mc_rotation_{}", uuid::Uuid::new_v4().simple()));
        let files = vec!["a.jsonl", "b.jsonl", "c.jsonl", "d.jsonl"];
        let mut visited = BTreeSet::new();

        for _ in 0..2 {
            let home = Home::open(root.clone()).unwrap();
            let batch = rotate_items(
                &home,
                "test-files",
                files.clone(),
                |value| value.to_string(),
                2,
            )
            .unwrap();
            assert_eq!(batch.len(), 2);
            visited.extend(batch);
        }

        assert_eq!(visited.len(), files.len());
        let home = Home::open(root.clone()).unwrap();
        let next = rotate_items(
            &home,
            "test-files",
            files.clone(),
            |value| value.to_string(),
            2,
        )
        .unwrap();
        assert_eq!(next.len(), 2);
        assert!(
            next.iter()
                .all(|item| files.iter().any(|file| file == item))
        );
        drop(home);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn partial_and_oversized_rows_do_not_consume_the_next_message() {
        let mut input = std::io::Cursor::new(vec![b'x'; MAX_TRANSCRIPT_LINE as usize + 5]);
        let mut buffer = Vec::new();
        assert_eq!(complete_line(&mut input, &mut buffer).unwrap(), 0);
        assert_eq!(input.position(), 0);
        input.get_mut().extend_from_slice(b"\n{}\n\xe2");
        assert_eq!(
            complete_line(&mut input, &mut buffer).unwrap(),
            MAX_TRANSCRIPT_LINE as usize
        );
        assert!(buffer.is_empty());
        assert_eq!(complete_line(&mut input, &mut buffer).unwrap(), 3);
        assert_eq!(buffer, b"{}\n");
        assert_eq!(complete_line(&mut input, &mut buffer).unwrap(), 0);
        input.get_mut().extend_from_slice(b"\x82\xac\n");
        assert_eq!(complete_line(&mut input, &mut buffer).unwrap(), 4);
        assert_eq!(buffer, "€\n".as_bytes());
    }

    #[test]
    fn codex_rollout_to_reviewed_memory_preserves_its_visible_source() {
        use crate::evidence::MemoryEvidenceView;
        use crate::semantic::SemanticEngine;

        let fixture =
            std::env::temp_dir().join(format!("mc-codex-e2e-{}", uuid::Uuid::new_v4().simple()));
        let home = Home::open(fixture.join("memorycore")).unwrap();
        let project = fixture.join("workspace").join("synthetic-app");
        fs::create_dir_all(&project).unwrap();

        let mut cfg = home.load_config().unwrap();
        cfg.workspaces = vec![fixture.join("workspace").to_string_lossy().into_owned()];
        cfg.max_rolling_backups = 0;
        let entry = home
            .ensure_project_registered(&mut cfg, &project, None)
            .unwrap();

        let observed_at =
            crate::utc_string(Timestamp::now() - jiff::SignedDuration::from_hours(48));
        let rollout = fixture.join("rollout-synthetic.jsonl");
        let rows = [
            serde_json::json!({
                "type": "session_meta",
                "payload": {
                    "id": "synthetic-chat-2026",
                    "cwd": project
                }
            }),
            serde_json::json!({
                "type": "response_item",
                "timestamp": observed_at,
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "content": [{
                        "type": "output_text",
                        "text": "Decision: Always package the synthetic archive as Zstandard for the nightly validation pipeline."
                    }]
                }
            }),
        ];
        fs::write(
            &rollout,
            rows.iter()
                .map(serde_json::Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .unwrap();

        let transcript = fs::read(&rollout).unwrap();
        fs::write(&rollout, &transcript[..transcript.len() - 5]).unwrap();
        assert_eq!(ingest_codex_file(&home, &mut cfg, &rollout).unwrap().0, 0);
        fs::write(&rollout, transcript).unwrap();
        let (inserted, touched_project) = ingest_codex_file(&home, &mut cfg, &rollout).unwrap();
        assert_eq!(inserted, 1);
        assert_eq!(ingest_codex_file(&home, &mut cfg, &rollout).unwrap().0, 0);
        assert_eq!(touched_project.as_deref(), Some(project.as_path()));

        let (vault_dir, scope) = home.vault_dir_for_entry(&entry);
        let mut vault = Vault::open(vault_dir, scope).unwrap();
        let observed_epoch = observed_at.parse::<Timestamp>().unwrap().as_second() as f64;
        let synthetic_now = observed_epoch + (MIN_IDLE_SECONDS * 2) as f64;
        let idle = vault
            .idle_chats(MIN_IDLE_SECONDS, synthetic_now, 10)
            .unwrap();
        assert_eq!(idle.len(), 1);
        assert_eq!(idle[0].chat_id, "synthetic-chat-2026");

        let turns = vault
            .chat_turns("codex", "synthetic-chat-2026", 0, 40)
            .unwrap();
        assert_eq!(turns.len(), 1);
        let candidates = extract_candidates(&turns, "codex", 5);
        assert_eq!(candidates.len(), 1);
        assert!(candidates[0].summary.contains("Zstandard"));
        assert_eq!(candidates[0].source_event_id, turns[0].event_id);
        assert!(
            vault
                .read_captured_event(&turns[0].event_id)
                .unwrap()
                .is_some()
        );

        let receipt = vault
            .propose_consolidation(
                &idle[0].chat_id,
                &idle[0].client,
                idle[0].max_pk,
                &idle[0].last_activity_at,
                idle[0].external_context,
                true,
                100.0,
                synthetic_now,
                &candidates,
            )
            .unwrap();
        assert!(receipt.eligible);
        assert_eq!(receipt.created, 1);

        let proposals = vault.list_proposals("pending", 5).unwrap();
        let proposal = proposals.first().expect("one reviewable proposal");
        assert_eq!(proposal.client, "codex");
        assert_eq!(proposal.chat_id, "synthetic-chat-2026");
        assert_eq!(proposal.source_event_id, turns[0].event_id);
        let mut semantic = SemanticEngine::new(home.models_dir(), home.bin_dir());
        let accepted = vault
            .accept_proposal(
                &proposal.proposal_id,
                &proposal.review_digest,
                true,
                Some(&mut semantic),
                0,
            )
            .unwrap();
        semantic.unload();

        let inspected: MemoryEvidenceView = vault
            .inspect_memory(&accepted.memory_id, &project, false)
            .unwrap();
        assert!(
            inspected
                .evidence
                .iter()
                .any(|evidence| evidence.current_status == "captured_event_available")
        );
        assert_eq!(inspected.proposal_ids, vec![proposal.proposal_id.clone()]);

        let (recalled, _mode) = vault
            .recall_curated("Zstandard nightly archive", 5, None)
            .unwrap();
        assert!(
            recalled
                .iter()
                .any(|record| record.memory_id == accepted.memory_id)
        );
        let visible_source = vault
            .read_captured_event(&candidates[0].source_event_id)
            .unwrap()
            .expect("accepted memory keeps its source turn visible");
        assert!(visible_source.text.contains("Zstandard"));

        drop(vault);
        drop(home);
        fs::remove_dir_all(fixture).unwrap();
    }

    #[test]
    fn codex_xml_boilerplate_is_stripped_without_losing_real_user_or_assistant_text() {
        let mut events = Vec::new();
        let injected_only = serde_json::json!({
            "type": "response_item",
            "timestamp": "2026-12-23T00:00:00Z",
            "payload": {
                "type": "message",
                "role": "user",
                "content": [
                    {"type": "input_text", "text": "<environment_context><cwd>C:\\demo</cwd></environment_context>"},
                    {"type": "input_text", "text": "# AGENTS.md instructions for C:\\demo\n<INSTRUCTIONS>\nRule text.\n</INSTRUCTIONS>"},
                    {"type": "input_text", "text": "<skill><name>demo</name></skill>"},
                    {"type": "input_text", "text": "<SYSTEM_MESSAGE>internal</SYSTEM_MESSAGE>"}
                ]
            }
        });
        extract_codex_visible(&injected_only, "s1", 1, &mut events);
        assert!(
            events.is_empty(),
            "expected boilerplate-only turns skipped: {events:?}"
        );

        let mixed_and_prose = serde_json::json!({
            "type": "response_item",
            "timestamp": "2026-12-23T00:00:01Z",
            "payload": {
                "type": "message",
                "role": "user",
                "content": [
                    {"type": "input_text", "text": "<environment_context><shell>pwsh</shell></environment_context>\nActual user request here."},
                    {"type": "input_text", "text": "Why does <skill> show up in logs?"}
                ]
            }
        });
        extract_codex_visible(&mixed_and_prose, "s1", 2, &mut events);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].3, "Actual user request here.");
        assert_eq!(events[1].3, "Why does <skill> show up in logs?");

        let assistant = serde_json::json!({
            "type": "response_item",
            "timestamp": "2026-12-23T00:00:02Z",
            "payload": {
                "type": "message",
                "role": "assistant",
                "content": [
                    {"type": "output_text", "text": "<environment_context>quoted by assistant</environment_context>"}
                ]
            }
        });
        extract_codex_visible(&assistant, "s1", 3, &mut events);
        assert_eq!(events.len(), 3);
        assert!(events[2].3.contains("<environment_context>"));
    }
}
