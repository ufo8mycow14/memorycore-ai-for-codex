//! Compiled static markdown brief engine (`C:\MemoryCore\briefs\<slug>.md`).
//! Zero extra LLM tool round-trips, prompt-cache friendly, and strictly enforces `PointerOnly`
//! on privacy-sensitive projects (NDIS, ART, Family Tree, FOI, legal, etc.).
use crate::McResult;
use crate::crypto::{atomic_write, sha256_str};
use crate::format::{estimate_tokens, fit_token_budget, format_brief_text};
use crate::home::{BriefMode, Config, Home, ProjectEntry};
use crate::vault::{MemoryRecord, Vault};
use std::fs;
use std::path::{Path, PathBuf};

pub enum BriefSource<'project> {
    Project(&'project Path),
    Preferences,
    Compiled,
}

pub fn brief_memories(
    vault: &Vault,
    source: BriefSource<'_>,
) -> McResult<(Vec<MemoryRecord>, Vec<MemoryRecord>)> {
    let (mut pinned, mut recent): (Vec<_>, Vec<_>) = vault
        .list_memories(16, 0)?
        .into_iter()
        .partition(|memory| memory.pinned);
    recent.truncate(6);
    match source {
        BriefSource::Preferences => {}
        BriefSource::Project(root) => {
            vault.guard_recall_sources(&mut pinned, root)?;
            vault.guard_recall_sources(&mut recent, root)?;
        }
        BriefSource::Compiled => {
            let mut linked = vault.conn.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM memory_evidence WHERE scope=? AND memory_id=?)",
            )?;
            for memory in pinned.iter_mut().chain(&mut recent) {
                if linked.query_row([&vault.scope, &memory.memory_id], |row| {
                    row.get::<_, bool>(0)
                })? {
                    memory.subject = "Source-linked memory".to_owned();
                    memory.summary = format!(
                        "Check the current evidence with `mc inspect M:{}` before relying on this entry.",
                        memory.memory_id
                    );
                }
            }
        }
    }
    Ok((pinned, recent))
}

#[derive(Debug, Clone)]
pub struct BriefCompileOutcome {
    pub slug: String,
    pub mode: BriefMode,
    pub path: Option<PathBuf>,
    pub changed: bool,
    pub tokens: usize,
}

/// Compile (or clear if `PointerOnly`) the static markdown brief for one registered project.
/// Writes atomically ONLY when content hash changed so provider prompt caches stay hot.
pub fn compile_project_brief(
    home: &Home,
    _cfg: &Config,
    proj: &ProjectEntry,
) -> McResult<BriefCompileOutcome> {
    home.with_config_lock(|| compile_project_brief_locked(home, proj))
}

fn compile_project_brief_locked(home: &Home, proj: &ProjectEntry) -> McResult<BriefCompileOutcome> {
    let latest_cfg = home.load_config()?;
    let brief_path = home.brief_path_for_slug(&proj.slug);
    let current_mode = latest_cfg
        .projects
        .values()
        .find(|entry| {
            (!entry.vault_id.is_empty() && entry.vault_id == proj.vault_id)
                || crate::home::normalize_path_key(PathBuf::from(&entry.path).as_path())
                    == crate::home::normalize_path_key(PathBuf::from(&proj.path).as_path())
        })
        .map(|entry| entry.brief_mode)
        .unwrap_or(BriefMode::Compiled);
    let effective_mode = Home::effective_brief_mode(
        PathBuf::from(&proj.path).as_path(),
        &latest_cfg,
        current_mode,
        Some(proj.brief_mode),
    );
    if effective_mode == BriefMode::PointerOnly {
        // Hard privacy guarantee: NEVER leave plaintext project memory on disk for sensitive projects.
        let removed = match fs::remove_file(&brief_path) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => {
                return Err(format!(
                    "cannot remove plaintext brief for pointer-only project {} at {}: {error}",
                    proj.slug,
                    brief_path.display()
                )
                .into());
            }
        };
        return Ok(BriefCompileOutcome {
            slug: proj.slug.clone(),
            mode: BriefMode::PointerOnly,
            path: None,
            changed: removed,
            tokens: 0,
        });
    }

    let proj_path = PathBuf::from(&proj.path);
    let (vdir, scope) = home.vault_dir_for_entry(proj);
    let (pinned, recent, pending_count) = if vdir.join("vault.sqlite3").is_file() {
        let vault = Vault::open(vdir, scope)?;
        let (pinned, recent) = brief_memories(&vault, BriefSource::Compiled)?;
        let stats = vault.stats()?;
        (pinned, recent, stats.pending_proposals.max(0) as usize)
    } else {
        (Vec::new(), Vec::new(), 0)
    };

    let name = proj_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&proj.slug);

    // Note: static compiled briefs contain ONLY curated pinned/recent memories (never raw unverified chats!)
    // so they stay stable across turns and maximise provider prompt-cache hit rates.
    let rendered = if pinned.is_empty() && recent.is_empty() && pending_count == 0 {
        format!(
            "# MemoryCore Brief: {name}\nNo curated memories yet. Save durable decisions via `mc save -s \"...\" -m \"...\"`; deep search via `mc recall \"...\"`.\n"
        )
    } else {
        let mut body = format_brief_text(
            name,
            &pinned,
            &recent,
            &[],
            pending_count,
            latest_cfg.brief_max_tokens,
        );
        body.push_str("\n*Deep search: `mc recall \"<query>\"` | Save decision: `mc save -s \"<subject>\" -m \"<summary>\"`*\n");
        body
    };

    let rendered = fit_token_budget(&rendered, latest_cfg.brief_max_tokens);
    let tokens = estimate_tokens(&rendered);
    let new_hash = sha256_str(&rendered);
    let old_hash = fs::read_to_string(&brief_path).ok().map(|s| sha256_str(&s));
    let changed = old_hash.as_deref() != Some(new_hash.as_str());
    if changed {
        atomic_write(&brief_path, rendered.as_bytes())?;
    }

    Ok(BriefCompileOutcome {
        slug: proj.slug.clone(),
        mode: BriefMode::Compiled,
        path: Some(brief_path),
        changed,
        tokens,
    })
}

/// Compile global user preferences into `<HOME>/instructions/USER_PREFS.md` (<= 200 tokens).
pub fn compile_user_prefs_brief(home: &Home) -> McResult<BriefCompileOutcome> {
    home.with_config_lock(|| compile_user_prefs_brief_locked(home))
}

fn compile_user_prefs_brief_locked(home: &Home) -> McResult<BriefCompileOutcome> {
    let out_path = home.instructions_dir().join("USER_PREFS.md");
    let (vdir, scope) = home.prefs_vault_dir();
    let prefs = if vdir.join("vault.sqlite3").is_file() {
        let vault = Vault::open(vdir, scope)?;
        vault.list_memories(10, 0)?
    } else {
        Vec::new()
    };
    let mut rendered = String::from("# MemoryCore User Preferences\n");
    if prefs.is_empty() {
        rendered.push_str(
            "- No global preferences stored yet (`mc save --prefs -s \"...\" -m \"...\"`).\n",
        );
    } else {
        let mut used = estimate_tokens(&rendered);
        for p in &prefs {
            let line = format!(
                "- **{}**: {}\n",
                p.subject,
                crate::format::clip_clean(&p.summary, 160)
            );
            let cost = estimate_tokens(&line);
            if used + cost > 200 {
                break;
            }
            rendered.push_str(&line);
            used += cost;
        }
    }
    let tokens = estimate_tokens(&rendered);
    let new_hash = sha256_str(&rendered);
    let old_hash = fs::read_to_string(&out_path).ok().map(|s| sha256_str(&s));
    let changed = old_hash.as_deref() != Some(new_hash.as_str());
    if changed {
        atomic_write(&out_path, rendered.as_bytes())?;
    }
    Ok(BriefCompileOutcome {
        slug: "user_preferences".into(),
        mode: BriefMode::Compiled,
        path: Some(out_path),
        changed,
        tokens,
    })
}

/// Compile all registered project briefs + global user preferences.
pub fn compile_all_briefs(home: &Home, _cfg: &Config) -> McResult<Vec<BriefCompileOutcome>> {
    let latest_cfg = home.load_config()?;
    let mut results = Vec::new();
    let mut errors = Vec::new();
    let projects: Vec<_> = latest_cfg.projects.values().cloned().collect();

    for proj in projects.iter().filter(|entry| {
        Home::effective_brief_mode(
            PathBuf::from(&entry.path).as_path(),
            &latest_cfg,
            entry.brief_mode,
            None,
        ) == BriefMode::PointerOnly
    }) {
        match compile_project_brief(home, &latest_cfg, proj) {
            Ok(result) => results.push(result),
            Err(error) => errors.push(format!("project {} privacy cleanup: {error}", proj.slug)),
        }
    }

    match compile_user_prefs_brief(home) {
        Ok(result) => results.push(result),
        Err(error) => errors.push(format!("global user preferences: {error}")),
    }

    for proj in projects.iter().filter(|entry| {
        Home::effective_brief_mode(
            PathBuf::from(&entry.path).as_path(),
            &latest_cfg,
            entry.brief_mode,
            None,
        ) == BriefMode::Compiled
    }) {
        match compile_project_brief(home, &latest_cfg, proj) {
            Ok(result) => results.push(result),
            Err(error) => errors.push(format!("project {}: {error}", proj.slug)),
        }
    }

    if errors.is_empty() {
        Ok(results)
    } else {
        Err(format!(
            "one or more MemoryCore briefs could not be compiled: {}",
            errors.join("; ")
        )
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::semantic::SemanticEngine;

    #[test]
    fn pointer_only_project_never_writes_plaintext_brief_and_deletes_stale_file() {
        let tmp = std::env::temp_dir().join(format!("mc_brief_{}", uuid::Uuid::new_v4().simple()));
        let home = Home::open(tmp.join("home")).unwrap();
        let sens_dir = tmp.join("projects").join("ndis-case");
        fs::create_dir_all(&sens_dir).unwrap();
        let mut cfg = home.load_config().unwrap();
        let proj = home
            .ensure_project_registered(&mut cfg, &sens_dir, None)
            .unwrap();
        assert_eq!(proj.brief_mode, BriefMode::PointerOnly);

        // Save a secret-free sensitive memory into encrypted vault
        let (vdir, scope) = home.vault_dir_for("project", &sens_dir);
        let vault = Vault::open(vdir, scope).unwrap();
        let mut eng = SemanticEngine::new(home.models_dir(), home.bin_dir());
        vault
            .save_memory(
                "semantic",
                "Private note",
                "Confidential NDIS note stays encrypted only.",
                "",
                true,
                "curated",
                Some(&mut eng),
                1,
            )
            .unwrap();

        // Plant a stale brief file and verify compile removes it
        let stale = home.brief_path_for_slug(&proj.slug);
        fs::write(&stale, "stale plaintext").unwrap();
        let res = compile_project_brief(&home, &cfg, &proj).unwrap();
        assert_eq!(res.mode, BriefMode::PointerOnly);
        assert!(!stale.exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pointer_only_re_registration_cannot_compile_plaintext_brief() {
        let tmp =
            std::env::temp_dir().join(format!("mc_brief_mode_{}", uuid::Uuid::new_v4().simple()));
        let home = Home::open(tmp.join("home")).unwrap();
        let sens_dir = tmp.join("projects").join("clinical-records");
        fs::create_dir_all(&sens_dir).unwrap();
        let mut cfg = home.load_config().unwrap();
        let first = home
            .ensure_project_registered(&mut cfg, &sens_dir, Some(BriefMode::Compiled))
            .unwrap();
        let res = compile_project_brief(&home, &cfg, &first).unwrap();

        assert_eq!(first.brief_mode, BriefMode::PointerOnly);
        assert_eq!(res.mode, BriefMode::PointerOnly);
        assert!(!home.brief_path_for_slug(&first.slug).exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pointer_only_brief_cleanup_errors_are_reported() {
        let tmp = std::env::temp_dir().join(format!(
            "mc_brief_cleanup_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home = Home::open(tmp.join("home")).unwrap();
        let sens_dir = tmp.join("projects").join("clinical-records");
        fs::create_dir_all(&sens_dir).unwrap();
        let mut cfg = home.load_config().unwrap();
        let proj = home
            .ensure_project_registered(&mut cfg, &sens_dir, None)
            .unwrap();
        let stale = home.brief_path_for_slug(&proj.slug);
        fs::create_dir_all(&stale).unwrap();

        let err = compile_project_brief(&home, &cfg, &proj).unwrap_err();

        assert!(err.to_string().contains("cannot remove plaintext brief"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn compile_all_cleans_pointer_only_briefs_after_another_refresh_fails() {
        let tmp =
            std::env::temp_dir().join(format!("mc_brief_all_{}", uuid::Uuid::new_v4().simple()));
        let home = Home::open(tmp.join("home")).unwrap();
        let private_path = tmp.join("projects").join("clinical-records");
        let ordinary_path = tmp.join("projects").join("ordinary-project");
        fs::create_dir_all(&private_path).unwrap();
        fs::create_dir_all(&ordinary_path).unwrap();
        let mut cfg = home.load_config().unwrap();
        let private = home
            .ensure_project_registered(&mut cfg, &private_path, None)
            .unwrap();
        let ordinary = home
            .ensure_project_registered(&mut cfg, &ordinary_path, None)
            .unwrap();

        let private_brief = home.brief_path_for_slug(&private.slug);
        let ordinary_brief = home.brief_path_for_slug(&ordinary.slug);
        fs::write(&private_brief, "stale private plaintext").unwrap();
        fs::create_dir_all(&ordinary_brief).unwrap();

        let err = compile_all_briefs(&home, &cfg).unwrap_err();

        assert!(err.to_string().contains(&ordinary.slug));
        assert!(!private_brief.exists());
        let _ = fs::remove_dir_all(&tmp);
    }
}
