//! Read-only side-by-side importer from MemoryCore v1.x (`<workspace>/.memorycore`)
//! into single-home MemoryCore v2 (`C:\MemoryCore` / `~/.memorycore`). Never modifies or deletes v1 vaults.
use crate::McResult;
use crate::brief::compile_all_briefs;
use crate::crypto::{sha256_str, unprotect_local_key};
use crate::home::{Home, normalize_path_key};
use crate::semantic::SemanticEngine;
use crate::vault::Vault;
use flate2::read::ZlibDecoder;
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize)]
pub struct UpgradeV1Report {
    pub source_dir: PathBuf,
    pub target_home: PathBuf,
    pub v1_vaults_scanned: usize,
    pub projects_imported: usize,
    pub curated_memories_imported: usize,
    pub curated_memories_skipped_existing: usize,
    pub preferences_imported: usize,
    pub pointer_only_projects: usize,
    pub compiled_brief_projects: usize,
    pub v1_total_bytes: u64,
    pub v2_total_bytes: u64,
}

/// Safely import curated memories & preferences from v1.x `.memorycore` (read-only on source).
pub fn import_from_v1(home: &Home, v1_dir: &Path) -> McResult<UpgradeV1Report> {
    let v1_vaults = v1_dir.join("vaults");
    if !v1_vaults.is_dir() {
        return Err(format!("v1 vaults directory not found at {}", v1_vaults.display()).into());
    }
    let mut cfg = home.load_config()?;
    let mut engine = SemanticEngine::new(home.models_dir(), home.bin_dir());

    let mut v1_vaults_scanned = 0usize;
    let mut projects_imported = 0usize;
    let mut curated_imported = 0usize;
    let mut curated_skipped = 0usize;
    let mut prefs_imported = 0usize;

    for entry in fs::read_dir(&v1_vaults)? {
        let entry = entry?;
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let host_json = dir.join("host.json");
        let db_path = dir.join("memory.sqlite3");
        let key_path = dir.join("key.dpapi");
        if !host_json.is_file() || !db_path.is_file() || !key_path.is_file() {
            continue;
        }
        v1_vaults_scanned += 1;
        let Ok(raw_host) = fs::read_to_string(&host_json) else {
            continue;
        };
        let Ok(host_val) = serde_json::from_str::<Value>(&raw_host) else {
            continue;
        };
        let Some(sess) = host_val
            .get("sessions")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        else {
            continue;
        };
        let Some(src_root_str) = sess.get("source_root").and_then(Value::as_str) else {
            continue;
        };
        let Some(v1_scope) = sess.get("scope").and_then(Value::as_str) else {
            continue;
        };
        let src_root = PathBuf::from(src_root_str);
        if !src_root.is_dir() {
            continue;
        }
        // Skip capture-only vaults (`project_capture` / `capture/origins`) — v2 captures cleanly without multi-GB tool dumps!
        let norm_src = normalize_path_key(&src_root);
        let cap_scope = format!(
            "project:{}",
            sha256_str(&format!("project_capture\0{norm_src}"))
        );
        let proj_scope = format!("project:{}", sha256_str(&format!("project\0{norm_src}")));
        let pref_scope = format!(
            "project:{}",
            sha256_str(&format!("user_preferences\0{norm_src}"))
        );

        if v1_scope == cap_scope || norm_src.contains("capture\\origins") {
            continue;
        }
        let is_prefs = v1_scope == pref_scope;
        if !is_prefs && v1_scope != proj_scope {
            continue;
        }

        // Open v1 SQLCipher vault strictly read-only!
        let Ok(blob) = fs::read(&key_path) else {
            continue;
        };
        let Ok(raw_key) = unprotect_local_key(&blob) else {
            continue;
        };
        if raw_key.len() != 32 {
            continue;
        }
        let Ok(rows) = read_v1_active_memories(&db_path, &raw_key, v1_scope) else {
            continue;
        };
        if rows.is_empty() && !is_prefs {
            // Still register real project if it had a curated vault, or skip empty ones to keep v2 tidy
            continue;
        }

        let target_vault = if is_prefs {
            let (d, s) = home.prefs_vault_dir();
            Vault::open(d, s)?
        } else {
            let proj_entry = home.ensure_project_registered(&mut cfg, &src_root, None)?;
            let (d, s) = home.vault_dir_for_entry(&proj_entry);
            projects_imported += 1;
            Vault::open(d, s)?
        };

        let existing_subjects: BTreeSet<String> = target_vault
            .list_memories(500, 0)?
            .into_iter()
            .map(|m| m.subject.trim().to_lowercase())
            .collect();

        for row in rows {
            if existing_subjects.contains(&row.subject.trim().to_lowercase()) {
                curated_skipped += 1;
                continue;
            }
            if target_vault
                .save_memory(
                    &row.kind,
                    &row.subject,
                    &row.summary,
                    &row.keywords,
                    row.pinned,
                    "migrated:v1",
                    Some(&mut engine),
                    0, // single backup after batch
                )
                .is_ok()
            {
                if is_prefs {
                    prefs_imported += 1;
                } else {
                    curated_imported += 1;
                }
            }
        }
    }

    engine.unload();
    let briefs = compile_all_briefs(home, &cfg)?;
    let pointer_only_projects = cfg
        .projects
        .values()
        .filter(|p| p.brief_mode == crate::home::BriefMode::PointerOnly)
        .count();
    let compiled_brief_projects = briefs
        .iter()
        .filter(|b| b.slug != "user_preferences" && b.path.is_some())
        .count();

    Ok(UpgradeV1Report {
        source_dir: v1_dir.to_path_buf(),
        target_home: home.root.clone(),
        v1_vaults_scanned,
        projects_imported,
        curated_memories_imported: curated_imported,
        curated_memories_skipped_existing: curated_skipped,
        preferences_imported: prefs_imported,
        pointer_only_projects,
        compiled_brief_projects,
        v1_total_bytes: total_dir_bytes(v1_dir),
        v2_total_bytes: total_dir_bytes(&home.root),
    })
}

struct V1MemoryRow {
    kind: String,
    subject: String,
    summary: String,
    keywords: String,
    pinned: bool,
}

fn read_v1_active_memories(
    db_path: &Path,
    raw_key: &Zeroizing<Vec<u8>>,
    v1_scope: &str,
) -> McResult<Vec<V1MemoryRow>> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    #[cfg(feature = "sqlcipher")]
    {
        conn.execute_batch("PRAGMA cipher_log_level=ERROR;")?;
        let key_hex = Zeroizing::new(hex::encode(raw_key.as_slice()));
        let sql = Zeroizing::new(format!("PRAGMA key=\"x'{}'\";", key_hex.as_str()));
        conn.execute_batch(sql.as_str())?;
    }
    let _ = raw_key;
    // Check if cortex_memory exists
    let has_table: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='cortex_memory')",
        [],
        |r| r.get(0),
    )?;
    if !has_table {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT memory_type, payload_blob, pinned FROM cortex_memory WHERE scope=? AND status=0 ORDER BY pinned DESC, updated_at DESC",
    )?;
    let mut out = Vec::new();
    for row in stmt
        .query_map([v1_scope], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)? != 0,
            ))
        })?
        .flatten()
    {
        if let Ok(fields) = decode_bm1(&row.1) {
            let kind = match row.0 {
                1 => "episodic",
                3 => "procedural",
                _ => "semantic",
            };
            out.push(V1MemoryRow {
                kind: kind.to_owned(),
                subject: fields[0].clone(),
                summary: fields[1].clone(),
                keywords: fields[2].clone(),
                pinned: row.2,
            });
        }
    }
    Ok(out)
}

fn decode_bm1(blob: &[u8]) -> McResult<[String; 5]> {
    if blob.is_empty() {
        return Err("empty bm1 blob".into());
    }
    let raw = match blob[0] {
        b'N' => blob[1..].to_vec(),
        b'Z' => {
            let mut dec = ZlibDecoder::new(&blob[1..]);
            let mut buf = Vec::new();
            dec.read_to_end(&mut buf)?;
            buf
        }
        _ => return Err("unknown bm1 marker".into()),
    };
    if !raw.starts_with(b"BM1") {
        return Err("invalid bm1 header".into());
    }
    let mut off = 3usize;
    let mut fields = Vec::with_capacity(5);
    for _ in 0..5 {
        let len = read_varint(&raw, &mut off)? as usize;
        let end = off.checked_add(len).ok_or("bm1 overflow")?;
        let slice = raw.get(off..end).ok_or("bm1 truncated")?;
        fields.push(std::str::from_utf8(slice)?.to_owned());
        off = end;
    }
    fields
        .try_into()
        .map_err(|_| "bm1 field count mismatch".into())
}

fn read_varint(raw: &[u8], off: &mut usize) -> McResult<u64> {
    let mut res = 0u64;
    for shift in (0..=63).step_by(7) {
        let b = *raw.get(*off).ok_or("truncated varint")?;
        *off += 1;
        res |= u64::from(b & 127) << shift;
        if b & 128 == 0 {
            return Ok(res);
        }
    }
    Err("invalid varint".into())
}

fn total_dir_bytes(path: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if let Ok(m) = fs::symlink_metadata(&p) {
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                total = total.saturating_add(total_dir_bytes(&p));
            } else {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}
