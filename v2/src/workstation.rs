//! Full AI Workstation Blueprint Scanner, Credential-Scrubbed Config Collector,
//! and Migration / Post-Restore Instruction Generator.
//! Learns the user's entire markdown instruction hierarchy, skills, MCP servers, plugins,
//! harnesses, and exact project/database directory map across all installed AI programs.
use crate::McResult;
use crate::adapters::detect_adapters;
use crate::home::{BriefMode, Config, Home, normalize_path_key};
use crate::policy::redact_text;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_ASSET_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_TOTAL_WORKSTATION_BYTES: u64 = 48 * 1024 * 1024;
pub const SECRET_PLACEHOLDER: &str = "<RE-ENTER_SECRET_ON_NEW_PC>";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkstationBlueprint {
    pub schema_version: u32,
    pub created_at: String,
    pub memorycore_version: String,
    pub source_os: String,
    pub source_user_home: String,
    pub source_memorycore_home: String,
    pub source_workspaces: Vec<String>,
    pub ai_programs: Vec<DiscoveredAgent>,
    pub markdown_files: Vec<ArchivedAsset>,
    pub skills: Vec<DiscoveredSkill>,
    pub mcp_servers: Vec<DiscoveredMcp>,
    pub plugins: Vec<DiscoveredPlugin>,
    pub harnesses: Vec<DiscoveredHarness>,
    pub configs: Vec<ArchivedAsset>,
    pub projects: Vec<DiscoveredProject>,
    pub secrets_to_reenter: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredAgent {
    pub id: String,
    pub name: String,
    pub config_dir: String,
    pub markdown_file: String,
    pub access_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivedAsset {
    pub archive_rel: String,
    pub target_scope: String, // "user_home" | "memorycore_home" | "workspace"
    pub relative_target: String,
    pub adapter_id: String,
    pub kind: String, // "markdown" | "mcp_config" | "skills_index" | "plugin_config" | "workspace_control"
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredSkill {
    pub name: String,
    pub client: String,
    pub archive_prefix: String,
    pub target_scope: String,
    pub relative_target: String,
    pub file_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredMcp {
    pub name: String,
    pub client: String,
    pub command: String,
    pub args: Vec<String>,
    pub env_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPlugin {
    pub name: String,
    pub client: String,
    pub kind: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredHarness {
    pub name: String,
    pub client: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredProject {
    pub name: String,
    pub slug: String,
    pub path: String,
    pub vault_id: String,
    pub brief_mode: BriefMode,
    pub git_remote: Option<String>,
    pub git_branch: Option<String>,
    pub has_agents_md: bool,
    pub has_handoff_md: bool,
    pub markers: Vec<String>,
}

/// Scan the full local AI workstation and collect all portable, credential-scrubbed assets.
pub fn scan_workstation(
    home: &Home,
    cfg: &Config,
) -> McResult<(WorkstationBlueprint, BTreeMap<String, Vec<u8>>)> {
    let user_home = dirs::home_dir().unwrap_or_default();
    let mut staged: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_bytes = 0u64;
    let mut secrets_set = BTreeSet::<String>::new();

    let adapters = detect_adapters(home);
    let mut ai_programs = Vec::new();
    let mut markdown_files = Vec::new();
    let mut skills = Vec::new();
    let mut mcp_servers = Vec::new();
    let mut plugins = Vec::new();
    let mut harnesses = Vec::new();
    let mut configs = Vec::new();

    // 1) Scan every detected AI program's markdown instructions, rules, skills, MCPs & plugins
    for ad in &adapters {
        if !ad.detected {
            continue;
        }
        ai_programs.push(DiscoveredAgent {
            id: ad.id.to_owned(),
            name: ad.name.to_owned(),
            config_dir: ad.config_dir.to_string_lossy().into_owned(),
            markdown_file: ad.markdown_file.to_string_lossy().into_owned(),
            access_mode: ad.access_mode.to_owned(),
        });

        // Primary markdown instruction file
        if ad.markdown_file.is_file()
            && ad.id != "universal"
            && let Some((scope, rel)) =
                relativize_target(&ad.markdown_file, &user_home, &home.root, &cfg.workspaces)
        {
            collect_markdown_asset(
                &ad.markdown_file,
                &format!("workstation/markdown/{}/{}", ad.id, sanitize_rel(&rel)),
                scope,
                &rel,
                ad.id,
                &mut markdown_files,
                &mut staged,
                &mut total_bytes,
            );
        }

        // Extra Codex global markdown files (AGENTS.override.md, RTK.md)
        if ad.id == "codex" {
            for extra in ["AGENTS.override.md", "RTK.md"] {
                let p = ad.config_dir.join(extra);
                if p.is_file()
                    && let Some((scope, rel)) =
                        relativize_target(&p, &user_home, &home.root, &cfg.workspaces)
                {
                    collect_markdown_asset(
                        &p,
                        &format!("workstation/markdown/codex/{extra}"),
                        scope,
                        &rel,
                        "codex",
                        &mut markdown_files,
                        &mut staged,
                        &mut total_bytes,
                    );
                }
            }
        }

        // Extra Hermes USER.md
        if ad.id == "hermes" {
            let p = ad.config_dir.join("memories").join("USER.md");
            if p.is_file()
                && let Some((scope, rel)) =
                    relativize_target(&p, &user_home, &home.root, &cfg.workspaces)
            {
                collect_markdown_asset(
                    &p,
                    "workstation/markdown/hermes/USER.md",
                    scope,
                    &rel,
                    "hermes",
                    &mut markdown_files,
                    &mut staged,
                    &mut total_bytes,
                );
            }
        }

        // Rules / playbooks directories (markdown & rule files only)
        if let Some(rdir) = &ad.rules_dir
            && rdir.is_dir()
        {
            collect_rules_dir(
                rdir,
                ad.id,
                &user_home,
                &home.root,
                &cfg.workspaces,
                &mut markdown_files,
                &mut staged,
                &mut total_bytes,
            );
        }

        // Skills directory or skills.json index
        if let Some(sdir) = &ad.skills_dir {
            if sdir.is_dir() {
                collect_skills_root(
                    sdir,
                    ad.id,
                    &user_home,
                    &home.root,
                    &cfg.workspaces,
                    &mut skills,
                    &mut staged,
                    &mut total_bytes,
                );
            } else if sdir.is_file()
                && let Some((scope, rel)) =
                    relativize_target(sdir, &user_home, &home.root, &cfg.workspaces)
            {
                collect_scrubbed_config(
                    sdir,
                    &format!(
                        "workstation/configs/{}/{}",
                        ad.id,
                        sdir.file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("skills.json")
                    ),
                    scope,
                    &rel,
                    ad.id,
                    "skills_index",
                    &mut configs,
                    &mut staged,
                    &mut total_bytes,
                    &mut secrets_set,
                );
            }
        }

        // MCP / harness / plugin config files (strictly credential-scrubbed!)
        if let Some(mcfg) = &ad.mcp_config_file
            && mcfg.is_file()
        {
            parse_and_collect_agent_config(
                mcfg,
                ad.id,
                &user_home,
                &home.root,
                &cfg.workspaces,
                &mut mcp_servers,
                &mut plugins,
                &mut harnesses,
                &mut configs,
                &mut staged,
                &mut total_bytes,
                &mut secrets_set,
            );
        }

        // Claude settings.json (non-secret preferences/hooks)
        if ad.id == "claude" {
            let settings = ad.config_dir.join("settings.json");
            if settings.is_file()
                && let Some((scope, rel)) =
                    relativize_target(&settings, &user_home, &home.root, &cfg.workspaces)
            {
                collect_scrubbed_config(
                    &settings,
                    "workstation/configs/claude/settings.json",
                    scope,
                    &rel,
                    "claude",
                    "plugin_config",
                    &mut configs,
                    &mut staged,
                    &mut total_bytes,
                    &mut secrets_set,
                );
            }
        }
    }

    // 2) Shared ~/.agents/skills root (shared across Codex, Antigravity, Claude, Hermes, etc.)
    let shared_skills = user_home.join(".agents").join("skills");
    if shared_skills.is_dir() {
        collect_skills_root(
            &shared_skills,
            "shared_agents",
            &user_home,
            &home.root,
            &cfg.workspaces,
            &mut skills,
            &mut staged,
            &mut total_bytes,
        );
    }

    // 3) Workspace shared entry markdown & project registry (START_HERE.md, AGENTS.md, control/AGENT_ENTRY.md, control/registry/projects.json)
    for ws_str in &cfg.workspaces {
        let ws = PathBuf::from(ws_str);
        if !ws.is_dir() {
            continue;
        }
        for rel in [
            "START_HERE.md",
            "AGENTS.md",
            "control/AGENT_ENTRY.md",
            "control/registry/projects.json",
        ] {
            let full = ws.join(rel);
            if full.is_file() {
                let kind = if rel.ends_with(".json") {
                    "workspace_control"
                } else {
                    "markdown"
                };
                if let Ok(raw) = fs::read_to_string(&full) {
                    let (clean, _) = redact_text(&raw, MAX_ASSET_FILE_BYTES as usize);
                    let bytes = clean.into_bytes();
                    if total_bytes + bytes.len() as u64 <= MAX_TOTAL_WORKSTATION_BYTES {
                        let arch = format!("workstation/workspace/{rel}");
                        total_bytes += bytes.len() as u64;
                        let target_list = if kind == "markdown" {
                            &mut markdown_files
                        } else {
                            &mut configs
                        };
                        target_list.push(ArchivedAsset {
                            archive_rel: arch.clone(),
                            target_scope: "workspace".into(),
                            relative_target: rel.to_owned(),
                            adapter_id: "workspace".into(),
                            kind: kind.into(),
                            bytes: bytes.len(),
                        });
                        staged.insert(arch, bytes);
                    }
                }
            }
        }
    }

    // 4) Complete Project & Database Map (combining MemoryCore config.toml + workspace projects/* directories)
    let projects = discover_all_projects(
        home,
        cfg,
        &mut markdown_files,
        &mut staged,
        &mut total_bytes,
    );

    let bp = WorkstationBlueprint {
        schema_version: 2,
        created_at: crate::utc_now(),
        memorycore_version: crate::VERSION.into(),
        source_os: std::env::consts::OS.into(),
        source_user_home: user_home.to_string_lossy().into_owned(),
        source_memorycore_home: home.root.to_string_lossy().into_owned(),
        source_workspaces: cfg.workspaces.clone(),
        ai_programs,
        markdown_files,
        skills,
        mcp_servers,
        plugins,
        harnesses,
        configs,
        projects,
        secrets_to_reenter: secrets_set.into_iter().collect(),
    };

    Ok((bp, staged))
}

fn discover_all_projects(
    home: &Home,
    cfg: &Config,
    markdown_files: &mut Vec<ArchivedAsset>,
    staged: &mut BTreeMap<String, Vec<u8>>,
    total_bytes: &mut u64,
) -> Vec<DiscoveredProject> {
    let mut by_norm: BTreeMap<String, DiscoveredProject> = BTreeMap::new();

    // First include every MemoryCore-registered project with its exact vault_id
    for entry in cfg.projects.values() {
        let p = PathBuf::from(&entry.path);
        let norm = normalize_path_key(&p);
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&entry.slug)
            .to_owned();
        let (git_remote, git_branch) = read_git_info(&p);
        let markers = detect_project_markers(&p);
        let has_agents = p.join("AGENTS.md").is_file();
        let has_handoff = p.join("HANDOFF.md").is_file() || p.join("RECOVERY_HANDOFF.md").is_file();
        let vid = if !entry.vault_id.is_empty() {
            entry.vault_id.clone()
        } else {
            Home::canonical_project_id("project", &p)
        };
        // Snapshot non-sensitive project AGENTS.md into the blueprint (never README.md, never PointerOnly projects!)
        if entry.brief_mode == BriefMode::Compiled && has_agents {
            let agents_path = p.join("AGENTS.md");
            if let Some(rel) = relative_to_any_workspace(&agents_path, &cfg.workspaces) {
                collect_markdown_asset(
                    &agents_path,
                    &format!("workstation/projects/{}/AGENTS.md", entry.slug),
                    "workspace",
                    &rel,
                    &format!("project:{}", entry.slug),
                    markdown_files,
                    staged,
                    total_bytes,
                );
            }
        }
        by_norm.insert(
            norm,
            DiscoveredProject {
                name,
                slug: entry.slug.clone(),
                path: entry.path.clone(),
                vault_id: vid,
                brief_mode: entry.brief_mode,
                git_remote,
                git_branch,
                has_agents_md: has_agents,
                has_handoff_md: has_handoff,
                markers,
            },
        );
    }

    // Also discover unregistered directories under <workspace>/projects/* so every project directory is mapped!
    for ws_str in &cfg.workspaces {
        let pdir = PathBuf::from(ws_str).join("projects");
        if let Ok(rd) = fs::read_dir(&pdir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_dir() {
                    continue;
                }
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    continue;
                }
                let norm = normalize_path_key(&p);
                if by_norm.contains_key(&norm) {
                    continue;
                }
                let slug = Home::slug_for_path(&p);
                let mode = Home::classify_brief_mode(&p, cfg);
                let (git_remote, git_branch) = read_git_info(&p);
                let markers = detect_project_markers(&p);
                let has_agents = p.join("AGENTS.md").is_file();
                let has_handoff =
                    p.join("HANDOFF.md").is_file() || p.join("RECOVERY_HANDOFF.md").is_file();
                let vid = Home::canonical_project_id("project", &p);
                if mode == BriefMode::Compiled
                    && has_agents
                    && let Some(rel) =
                        relative_to_any_workspace(&p.join("AGENTS.md"), &cfg.workspaces)
                {
                    collect_markdown_asset(
                        &p.join("AGENTS.md"),
                        &format!("workstation/projects/{slug}/AGENTS.md"),
                        "workspace",
                        &rel,
                        &format!("project:{slug}"),
                        markdown_files,
                        staged,
                        total_bytes,
                    );
                }
                by_norm.insert(
                    norm,
                    DiscoveredProject {
                        name,
                        slug,
                        path: p.to_string_lossy().into_owned(),
                        vault_id: vid,
                        brief_mode: mode,
                        git_remote,
                        git_branch,
                        has_agents_md: has_agents,
                        has_handoff_md: has_handoff,
                        markers,
                    },
                );
            }
        }
    }
    let _ = home;
    by_norm.into_values().collect()
}

fn read_git_info(project_dir: &Path) -> (Option<String>, Option<String>) {
    let git_dir = project_dir.join(".git");
    if !git_dir.is_dir() {
        return (None, None);
    }
    let branch = fs::read_to_string(git_dir.join("HEAD"))
        .ok()
        .and_then(|s| s.trim().strip_prefix("ref: refs/heads/").map(str::to_owned));
    let mut remote = None;
    if let Ok(cfg_txt) = fs::read_to_string(git_dir.join("config")) {
        let mut in_origin = false;
        for line in cfg_txt.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                in_origin = t.eq_ignore_ascii_case("[remote \"origin\"]");
            } else if in_origin
                && let Some(rest) = t.strip_prefix("url")
                && let Some((_, url)) = rest.split_once('=')
            {
                let u = url.trim();
                // Scrub embedded credentials from git URLs if any
                let (clean, _) = redact_text(u, 512);
                remote = Some(clean);
                break;
            }
        }
    }
    (remote, branch)
}

fn detect_project_markers(dir: &Path) -> Vec<String> {
    let mut m = Vec::new();
    for name in [
        ".git",
        "Cargo.toml",
        "pyproject.toml",
        "package.json",
        "AGENTS.md",
        "HANDOFF.md",
        "RECOVERY_HANDOFF.md",
    ] {
        if dir.join(name).exists() {
            m.push(name.to_owned());
        }
    }
    m
}

#[allow(clippy::too_many_arguments)]
fn collect_markdown_asset(
    path: &Path,
    archive_rel: &str,
    target_scope: &str,
    relative_target: &str,
    adapter_id: &str,
    out: &mut Vec<ArchivedAsset>,
    staged: &mut BTreeMap<String, Vec<u8>>,
    total_bytes: &mut u64,
) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if meta.len() > MAX_ASSET_FILE_BYTES || staged.contains_key(archive_rel) {
        return;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let (clean, _) = redact_text(&raw, MAX_ASSET_FILE_BYTES as usize);
    let bytes = clean.into_bytes();
    if *total_bytes + bytes.len() as u64 > MAX_TOTAL_WORKSTATION_BYTES {
        return;
    }
    *total_bytes += bytes.len() as u64;
    out.push(ArchivedAsset {
        archive_rel: archive_rel.to_owned(),
        target_scope: target_scope.to_owned(),
        relative_target: relative_target.to_owned(),
        adapter_id: adapter_id.to_owned(),
        kind: "markdown".into(),
        bytes: bytes.len(),
    });
    staged.insert(archive_rel.to_owned(), bytes);
}

#[allow(clippy::too_many_arguments)]
fn collect_rules_dir(
    dir: &Path,
    adapter_id: &str,
    user_home: &Path,
    mc_home: &Path,
    workspaces: &[String],
    out: &mut Vec<ArchivedAsset>,
    staged: &mut BTreeMap<String, Vec<u8>>,
    total_bytes: &mut u64,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        if !(name.ends_with(".md") || name.ends_with(".mdc") || name.ends_with(".txt")) {
            continue;
        }
        if is_sensitive_filename(&name) {
            continue;
        }
        if let Some((scope, rel)) = relativize_target(&p, user_home, mc_home, workspaces) {
            collect_markdown_asset(
                &p,
                &format!("workstation/rules/{adapter_id}/{name}"),
                scope,
                &rel,
                adapter_id,
                out,
                staged,
                total_bytes,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_skills_root(
    skills_dir: &Path,
    client: &str,
    user_home: &Path,
    mc_home: &Path,
    workspaces: &[String],
    out_skills: &mut Vec<DiscoveredSkill>,
    staged: &mut BTreeMap<String, Vec<u8>>,
    total_bytes: &mut u64,
) {
    let Ok(rd) = fs::read_dir(skills_dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_dir() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name == "node_modules" || name == "__pycache__" {
            continue;
        }
        let Some((scope, rel)) = relativize_target(&p, user_home, mc_home, workspaces) else {
            continue;
        };
        let prefix = format!("workstation/skills/{client}/{name}");
        let mut count = 0usize;
        collect_skill_tree(&p, &prefix, &mut count, staged, total_bytes, 0);
        if count > 0 {
            out_skills.push(DiscoveredSkill {
                name,
                client: client.to_owned(),
                archive_prefix: prefix,
                target_scope: scope.to_owned(),
                relative_target: rel,
                file_count: count,
            });
        }
    }
}

fn collect_skill_tree(
    dir: &Path,
    prefix: &str,
    count: &mut usize,
    staged: &mut BTreeMap<String, Vec<u8>>,
    total_bytes: &mut u64,
    depth: usize,
) {
    if depth > 6 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        if is_skipped_dir_or_file(&name) {
            continue;
        }
        let arch = format!("{prefix}/{name}");
        if meta.is_dir() {
            collect_skill_tree(&p, &arch, count, staged, total_bytes, depth + 1);
        } else if meta.is_file()
            && meta.len() <= MAX_ASSET_FILE_BYTES
            && let Ok(bytes) = fs::read(&p)
        {
            let final_bytes = if let Ok(txt) = std::str::from_utf8(&bytes) {
                redact_text(txt, MAX_ASSET_FILE_BYTES as usize)
                    .0
                    .into_bytes()
            } else {
                bytes
            };
            if *total_bytes + final_bytes.len() as u64 <= MAX_TOTAL_WORKSTATION_BYTES {
                *total_bytes += final_bytes.len() as u64;
                staged.insert(arch, final_bytes);
                *count += 1;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_and_collect_agent_config(
    path: &Path,
    adapter_id: &str,
    user_home: &Path,
    mc_home: &Path,
    workspaces: &[String],
    mcps: &mut Vec<DiscoveredMcp>,
    plugins: &mut Vec<DiscoveredPlugin>,
    harnesses: &mut Vec<DiscoveredHarness>,
    configs: &mut Vec<ArchivedAsset>,
    staged: &mut BTreeMap<String, Vec<u8>>,
    total_bytes: &mut u64,
    secrets_set: &mut BTreeSet<String>,
) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");

    // Parse JSON MCP configs (Antigravity, Claude, Cursor, Windsurf, Cline, Devin, Muse, OpenCode, Copilot)
    if fname.ends_with(".json")
        && let Ok(mut val) = serde_json::from_str::<JsonValue>(&raw)
    {
        // For ~/.claude.json, extract ONLY mcpServers so OAuth/session tokens never leave the device!
        if adapter_id == "claude" && fname == ".claude.json" {
            let extracted = val
                .get("mcpServers")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            val = serde_json::json!({"mcpServers": extracted});
        }
        if let Some(servers) = val
            .get("mcpServers")
            .or_else(|| val.get("mcp_servers"))
            .and_then(JsonValue::as_object)
        {
            for (name, spec) in servers {
                let cmd = spec
                    .get("command")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_owned();
                let args: Vec<String> = spec
                    .get("args")
                    .and_then(JsonValue::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(JsonValue::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let env_keys: Vec<String> = spec
                    .get("env")
                    .and_then(JsonValue::as_object)
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                mcps.push(DiscoveredMcp {
                    name: name.clone(),
                    client: adapter_id.to_owned(),
                    command: cmd,
                    args,
                    env_keys,
                });
            }
        }
        scrub_json_value(&mut val, adapter_id, secrets_set);
        if let Ok(pretty) = serde_json::to_string_pretty(&val)
            && let Some((scope, rel)) = relativize_target(path, user_home, mc_home, workspaces)
        {
            let arch = format!("workstation/configs/{adapter_id}/{fname}");
            let bytes = pretty.into_bytes();
            if *total_bytes + bytes.len() as u64 <= MAX_TOTAL_WORKSTATION_BYTES
                && !staged.contains_key(&arch)
            {
                *total_bytes += bytes.len() as u64;
                configs.push(ArchivedAsset {
                    archive_rel: arch.clone(),
                    target_scope: scope.to_owned(),
                    relative_target: rel,
                    adapter_id: adapter_id.to_owned(),
                    kind: "mcp_config".into(),
                    bytes: bytes.len(),
                });
                staged.insert(arch, bytes);
            }
        }
        return;
    }

    // Parse TOML configs (Codex config.toml, Kimi config.toml, Grok config.toml)
    if fname.ends_with(".toml")
        && let Ok(mut val) = toml::from_str::<toml::Value>(&raw)
    {
        if let Some(tbl) = val.get("mcp_servers").and_then(toml::Value::as_table) {
            for (name, spec) in tbl {
                let cmd = spec
                    .get("command")
                    .and_then(toml::Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let args: Vec<String> = spec
                    .get("args")
                    .and_then(toml::Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(toml::Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let env_keys: Vec<String> = spec
                    .get("env")
                    .and_then(toml::Value::as_table)
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                mcps.push(DiscoveredMcp {
                    name: name.clone(),
                    client: adapter_id.to_owned(),
                    command: cmd,
                    args,
                    env_keys,
                });
            }
        }
        if let Some(tbl) = val.get("plugins").and_then(toml::Value::as_table) {
            for (name, spec) in tbl {
                let enabled = spec
                    .get("enabled")
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(true);
                if enabled {
                    plugins.push(DiscoveredPlugin {
                        name: name.clone(),
                        client: adapter_id.to_owned(),
                        kind: "plugin".into(),
                        source: "config.toml".into(),
                    });
                }
            }
        }
        if let Some(tbl) = val.get("marketplaces").and_then(toml::Value::as_table) {
            for (name, spec) in tbl {
                let src = spec
                    .get("source")
                    .and_then(toml::Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                plugins.push(DiscoveredPlugin {
                    name: name.clone(),
                    client: adapter_id.to_owned(),
                    kind: "marketplace".into(),
                    source: src,
                });
            }
        }
        if val.get("hooks").is_some() {
            harnesses.push(DiscoveredHarness {
                name: format!("{adapter_id}-hooks"),
                client: adapter_id.to_owned(),
                path: path.to_string_lossy().into_owned(),
            });
        }
        scrub_toml_value(&mut val, adapter_id, secrets_set);
        if let Ok(pretty) = toml::to_string_pretty(&val)
            && let Some((scope, rel)) = relativize_target(path, user_home, mc_home, workspaces)
        {
            let arch = format!("workstation/configs/{adapter_id}/{fname}");
            let bytes = pretty.into_bytes();
            if *total_bytes + bytes.len() as u64 <= MAX_TOTAL_WORKSTATION_BYTES
                && !staged.contains_key(&arch)
            {
                *total_bytes += bytes.len() as u64;
                configs.push(ArchivedAsset {
                    archive_rel: arch.clone(),
                    target_scope: scope.to_owned(),
                    relative_target: rel,
                    adapter_id: adapter_id.to_owned(),
                    kind: "mcp_config".into(),
                    bytes: bytes.len(),
                });
                staged.insert(arch, bytes);
            }
        }
        return;
    }

    // YAML / generic text config (Hermes config.yaml, Aider .aider.conf.yml)
    if let Some((scope, rel)) = relativize_target(path, user_home, mc_home, workspaces) {
        collect_scrubbed_config(
            path,
            &format!("workstation/configs/{adapter_id}/{fname}"),
            scope,
            &rel,
            adapter_id,
            "mcp_config",
            configs,
            staged,
            total_bytes,
            secrets_set,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_scrubbed_config(
    path: &Path,
    archive_rel: &str,
    target_scope: &str,
    relative_target: &str,
    adapter_id: &str,
    kind: &str,
    configs: &mut Vec<ArchivedAsset>,
    staged: &mut BTreeMap<String, Vec<u8>>,
    total_bytes: &mut u64,
    secrets_set: &mut BTreeSet<String>,
) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let (clean, redactions) = redact_text(&raw, MAX_ASSET_FILE_BYTES as usize);
    if redactions > 0 {
        secrets_set.insert(format!(
            "{adapter_id}:{} ({redactions} redacted field(s))",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("config")
        ));
    }
    let bytes = clean.into_bytes();
    if *total_bytes + bytes.len() as u64 > MAX_TOTAL_WORKSTATION_BYTES
        || staged.contains_key(archive_rel)
    {
        return;
    }
    *total_bytes += bytes.len() as u64;
    configs.push(ArchivedAsset {
        archive_rel: archive_rel.to_owned(),
        target_scope: target_scope.to_owned(),
        relative_target: relative_target.to_owned(),
        adapter_id: adapter_id.to_owned(),
        kind: kind.to_owned(),
        bytes: bytes.len(),
    });
    staged.insert(archive_rel.to_owned(), bytes);
}

fn scrub_json_value(v: &mut JsonValue, ctx: &str, secrets: &mut BTreeSet<String>) {
    match v {
        JsonValue::Object(map) => {
            for (k, val) in map.iter_mut() {
                if is_sensitive_key(k) {
                    if !matches!(val, JsonValue::Null)
                        && val.as_str().map(|s| !s.is_empty()).unwrap_or(true)
                    {
                        secrets.insert(format!("{ctx}:{k}"));
                        *val = JsonValue::String(SECRET_PLACEHOLDER.to_owned());
                    }
                } else {
                    scrub_json_value(val, ctx, secrets);
                }
            }
        }
        JsonValue::Array(arr) => {
            for item in arr.iter_mut() {
                scrub_json_value(item, ctx, secrets);
            }
        }
        JsonValue::String(s) => {
            let (clean, n) = redact_text(s, 32_768);
            if n > 0 {
                secrets.insert(format!("{ctx}:inline_secret"));
                *s = clean;
            }
        }
        _ => {}
    }
}

fn scrub_toml_value(v: &mut toml::Value, ctx: &str, secrets: &mut BTreeSet<String>) {
    match v {
        toml::Value::Table(map) => {
            for (k, val) in map.iter_mut() {
                if is_sensitive_key(k) {
                    secrets.insert(format!("{ctx}:{k}"));
                    *val = toml::Value::String(SECRET_PLACEHOLDER.to_owned());
                } else {
                    scrub_toml_value(val, ctx, secrets);
                }
            }
        }
        toml::Value::Array(arr) => {
            for item in arr.iter_mut() {
                scrub_toml_value(item, ctx, secrets);
            }
        }
        toml::Value::String(s) => {
            let (clean, n) = redact_text(s, 32_768);
            if n > 0 {
                secrets.insert(format!("{ctx}:inline_secret"));
                *s = clean;
            }
        }
        _ => {}
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let low = key.to_lowercase();
    [
        "api_key",
        "apikey",
        "secret",
        "token",
        "password",
        "passwd",
        "passphrase",
        "authorization",
        "cookie",
        "credential",
        "private_key",
        "bearer",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

fn is_sensitive_filename(name: &str) -> bool {
    let low = name.to_lowercase();
    low.starts_with(".env")
        || low.contains("secret")
        || low.contains("credential")
        || low.contains("token")
        || low.contains("auth.json")
        || low.ends_with(".key")
        || low.ends_with(".pem")
        || low.ends_with(".pfx")
        || low.ends_with(".dpapi")
        || low.ends_with(".sqlite3")
        || low.ends_with(".db")
}

fn is_skipped_dir_or_file(name: &str) -> bool {
    let low = name.to_lowercase();
    matches!(
        low.as_str(),
        ".git"
            | "node_modules"
            | "__pycache__"
            | "target"
            | ".venv"
            | "venv"
            | "dist"
            | "build"
            | ".cache"
    ) || is_sensitive_filename(name)
}

fn relativize_target(
    path: &Path,
    user_home: &Path,
    mc_home: &Path,
    workspaces: &[String],
) -> Option<(&'static str, String)> {
    let p_norm = normalize_path_key(path);
    let mc_norm = normalize_path_key(mc_home);
    if let Some(rest) = strip_prefix_path(&p_norm, &mc_norm, path) {
        return Some(("memorycore_home", rest));
    }
    let u_norm = normalize_path_key(user_home);
    if let Some(rest) = strip_prefix_path(&p_norm, &u_norm, path) {
        return Some(("user_home", rest));
    }
    if let Some(rest) = relative_to_any_workspace(path, workspaces) {
        return Some(("workspace", rest));
    }
    None
}

fn relative_to_any_workspace(path: &Path, workspaces: &[String]) -> Option<String> {
    let p_norm = normalize_path_key(path);
    for ws in workspaces {
        let w_norm = normalize_path_key(Path::new(ws));
        if let Some(rest) = strip_prefix_path(&p_norm, &w_norm, path) {
            return Some(rest);
        }
    }
    None
}

fn strip_prefix_path(p_norm: &str, base_norm: &str, orig: &Path) -> Option<String> {
    if p_norm.starts_with(&format!("{base_norm}\\")) || p_norm.starts_with(&format!("{base_norm}/"))
    {
        let orig_s = orig.to_string_lossy();
        let tail = orig_s
            .get(base_norm.len() + 1..)
            .unwrap_or("")
            .replace('\\', "/");
        if !tail.is_empty() {
            return Some(tail);
        }
    }
    None
}

fn sanitize_rel(rel: &str) -> String {
    rel.replace('\\', "/").trim_start_matches('/').to_owned()
}

/// Render migration instructions for inclusion in the authenticated encrypted archive.
pub fn render_migration_instructions(bp: &WorkstationBlueprint, archive_filename: &str) -> String {
    let mut out = String::new();
    out.push_str("# MemoryCore Full Workstation Migration Guide\n\n");
    out.push_str(&format!(
        "- **Backup created:** `{}` (MemoryCore v`{}` on `{}`)\n",
        bp.created_at, bp.memorycore_version, bp.source_os
    ));
    out.push_str(&format!("- **Archive file:** `{archive_filename}` (the complete archive, including its manifest and workstation details, is authenticated and encrypted with Argon2id + AES-256-GCM)\n"));
    out.push_str(&format!(
        "- **Contents captured:** `{}` AI programs, `{}` markdown rules/instructions, `{}` skills, `{}` MCP servers, `{}` plugins/marketplaces, `{}` projects\n\n",
        bp.ai_programs.len(),
        bp.markdown_files.len(),
        bp.skills.len(),
        bp.mcp_servers.len(),
        bp.plugins.len(),
        bp.projects.len()
    ));

    out.push_str("## 1. Exact Folder Structure to Recreate on the New Device\n\n");
    out.push_str("MemoryCore originally lived in ONE central directory on the source device:\n\n");
    out.push_str("```text\n");
    out.push_str(&format!("{}\\\n", bp.source_memorycore_home));
    out.push_str(
        "├── bin\\mc.exe                    # Copy mc.exe (+ optional onnxruntime.dll) here\n",
    );
    out.push_str(&format!(
        "├── {archive_filename:<28} # Copy this backup archive here\n"
    ));
    out.push_str("├── config.toml                   # Restored automatically\n");
    out.push_str(
        "├── vaults\\                       # Restored & re-keyed to new PC DPAPI automatically\n",
    );
    out.push_str("├── briefs\\                       # Recompiled automatically (sensitive projects stay pointer_only)\n");
    out.push_str("├── instructions\\                 # Restored automatically\n");
    out.push_str("└── state\\POST_RESTORE_PLAN.md    # Generated on restore for your new AI\n");
    out.push_str("```\n\n");

    if !bp.source_workspaces.is_empty() {
        out.push_str("**Original workspace root(s):**\n");
        for ws in &bp.source_workspaces {
            out.push_str(&format!("- `{ws}`\n"));
        }
        out.push('\n');
    }

    out.push_str("## 2. Single-Command Restore / Reinstall on the New Device\n\n");
    out.push_str("1. Install your preferred AI software / CLI on the new device (ChatGPT/Codex, Antigravity, Claude Code, Kimi, Grok, Devin, Muse, Hermes, OpenCode, Cursor, etc.).\n");
    out.push_str(&format!(
        "2. Create `{}\\bin\\` and copy `mc.exe` (plus `{archive_filename}`) into `{}`.\n",
        bp.source_memorycore_home, bp.source_memorycore_home
    ));
    out.push_str("3. Open a terminal and run **one command**:\n\n");
    out.push_str("```powershell\n");
    out.push_str("$env:MEMORYCORE_MIGRATION_PASS = \"<your-migration-passphrase>\"\n");
    out.push_str(&format!(
        "& '{}\\bin\\mc.exe' restore '{}\\{archive_filename}' --apply --recreate-project-dirs\n",
        bp.source_memorycore_home, bp.source_memorycore_home
    ));
    out.push_str("```\n\n");
    out.push_str("*(If your workspace moved to a different drive or folder on the new PC, append `--remap \"OLD_PATH=NEW_PATH\"`, e.g. `--remap \"C:\\Projects=D:\\Work\"`. To preview without writing, omit `--apply`.)*\n\n");

    out.push_str("## 3. Prompt to Give Your New AI Agent to Finish Setup\n\n");
    out.push_str("Once `mc restore` finishes, open **any** AI program/CLI on the new PC and paste this prompt:\n\n");
    out.push_str("> Read `");
    out.push_str(&bp.source_memorycore_home);
    out.push_str("\\state\\POST_RESTORE_PLAN.md` and `");
    out.push_str(&bp.source_memorycore_home);
    out.push_str("\\instructions\\UNIVERSAL_AGENT.md`. Complete my workstation migration: verify all restored MemoryCore encrypted vaults, markdown rules, skills, MCP servers, plugins, and harnesses; clone any missing Git repositories into their exact mapped directories; reinstall any missing MCP/plugin runtime binaries; and show me the exact list of accounts/API keys I need to sign back into.\n\n");

    out.push_str("## 4. Backed-Up Projects & Database Map\n\n");
    out.push_str("| Project | Original Path | Privacy Mode | Vault ID | Git Remote |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
    for p in &bp.projects {
        let mode = match p.brief_mode {
            BriefMode::Compiled => "compiled",
            BriefMode::PointerOnly => "pointer_only",
        };
        let remote = p.git_remote.as_deref().unwrap_or("*(local only)*");
        out.push_str(&format!(
            "| {} | `{}` | `{}` | `{}` | `{}` |\n",
            p.name,
            p.path,
            mode,
            &p.vault_id[..12.min(p.vault_id.len())],
            remote
        ));
    }
    out.push('\n');

    if !bp.secrets_to_reenter.is_empty() {
        out.push_str("## 5. Credentials Intentionally Scrubbed (Re-enter on New PC)\n\n");
        out.push_str("For security, MemoryCore never exports API keys, OAuth tokens, or passwords in plaintext. Sign in or re-enter these on the new PC:\n\n");
        for s in &bp.secrets_to_reenter {
            out.push_str(&format!("- `{s}`\n"));
        }
        out.push('\n');
    }

    out
}

/// Generate `C:\MemoryCore\state\POST_RESTORE_PLAN.md` on the new device after `mc restore --apply`.
#[allow(clippy::too_many_arguments)]
pub fn render_post_restore_plan(
    bp: &WorkstationBlueprint,
    target_home: &Home,
    remaps: &[(String, String)],
    vaults_verified: usize,
    markdown_restored: usize,
    skills_restored: usize,
    configs_restored: usize,
    project_dirs_created: usize,
) -> String {
    let mut out = String::new();
    out.push_str("# MemoryCore Post-Restore Verification & AI Reinstall Plan\n\n");
    out.push_str(&format!(
        "- **Restored into:** `{}`\n",
        target_home.root.display()
    ));
    out.push_str(&format!(
        "- **Encrypted SQLCipher vaults verified:** `{vaults_verified}`\n"
    ));
    out.push_str(&format!(
        "- **Markdown instruction/rule files restored:** `{markdown_restored}`\n"
    ));
    out.push_str(&format!(
        "- **Skill files restored:** `{skills_restored}` (across `{}` skills)\n",
        bp.skills.len()
    ));
    out.push_str(&format!(
        "- **Credential-scrubbed MCP/plugin/harness configs restored:** `{configs_restored}`\n"
    ));
    out.push_str(&format!(
        "- **Project directories recreated:** `{project_dirs_created}`\n\n"
    ));

    out.push_str("## Step A — Clone Missing Git Repositories into Exact Project Paths\n\n");
    let mut any_clone = false;
    for p in &bp.projects {
        let mapped = remap_str(&p.path, remaps);
        if let Some(remote) = &p.git_remote {
            let target = PathBuf::from(&mapped);
            if !target.join(".git").exists() {
                any_clone = true;
                let branch_flag = p
                    .git_branch
                    .as_deref()
                    .map(|b| format!(" --branch {b}"))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "```powershell\ngit clone{branch_flag} \"{remote}\" \"{mapped}\"\n```\n"
                ));
            }
        }
    }
    if !any_clone {
        out.push_str(
            "All projects with Git remotes are already present locally (or local-only).\n\n",
        );
    }

    out.push_str("## Step B — Verify Restored MCP Servers, Plugins & Harnesses\n\n");
    if bp.mcp_servers.is_empty() && bp.plugins.is_empty() {
        out.push_str("No external MCP servers or plugins were recorded in the backup.\n\n");
    } else {
        for m in &bp.mcp_servers {
            out.push_str(&format!(
                "- **MCP `{}`** (`{}`): command `{}` args `{:?}`\n",
                m.name, m.client, m.command, m.args
            ));
        }
        for pl in &bp.plugins {
            out.push_str(&format!(
                "- **{} `{}`** (`{}`): source `{}`\n",
                pl.kind, pl.name, pl.client, pl.source
            ));
        }
        out.push('\n');
    }

    if !bp.secrets_to_reenter.is_empty() {
        out.push_str("## Step C — Re-enter Scrubbed Credentials / Sign In\n\n");
        for s in &bp.secrets_to_reenter {
            out.push_str(&format!("- `{s}` (currently `{SECRET_PLACEHOLDER}`)\n"));
        }
        out.push('\n');
    }

    out.push_str("## Step D — Final Health Check\n\n");
    out.push_str("```powershell\n");
    out.push_str(&format!(
        "& '{}\\bin\\mc.exe' status\n",
        target_home.root.display()
    ));
    out.push_str(&format!(
        "& '{}\\bin\\mc.exe' adapters\n",
        target_home.root.display()
    ));
    out.push_str("```\n");
    out
}

pub fn remap_str(input: &str, remaps: &[(String, String)]) -> String {
    let mut cur = input.to_owned();
    for (from, to) in remaps {
        if !from.is_empty() && cur.to_lowercase().starts_with(&from.to_lowercase()) {
            let suffix = &cur[from.len()..];
            cur = format!("{to}{suffix}");
        }
    }
    cur
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_and_toml_scrubbing_removes_secrets_and_tracks_checklist() {
        let mut j = serde_json::json!({
            "mcpServers": {
                "demo": {
                    "command": "node",
                    "env": {
                        "OPENAI_API_KEY": "sk-proj-1234567890abcdefghij123456",
                        "PUBLIC_MODE": "strict"
                    }
                }
            }
        });
        let mut secrets = BTreeSet::new();
        scrub_json_value(&mut j, "claude", &mut secrets);
        assert_eq!(
            j["mcpServers"]["demo"]["env"]["OPENAI_API_KEY"],
            SECRET_PLACEHOLDER
        );
        assert_eq!(j["mcpServers"]["demo"]["env"]["PUBLIC_MODE"], "strict");
        assert!(secrets.contains("claude:OPENAI_API_KEY"));
    }
}
