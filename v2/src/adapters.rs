//! Universal AI Program Adapter & Non-Destructive Markdown Instruction Manager.
//! Supports ChatGPT/Codex, Antigravity (Standard + CPA bridge), Gemini CLI, Claude Code,
//! Claude Desktop, Kimi Code, xAI/Grok Build, Hermes Agent, Devin CLI, Muse, OpenCode/DeepSeek,
//! Cursor, Windsurf, Aider, Cline/Roo Code, GitHub Copilot, and any physical/custom CLI agent.
//! NEVER touches README.md and NEVER overwrites hand-written user rules (uses fenced managed blocks only).
use crate::McResult;
use crate::crypto::atomic_write;
use crate::home::{BriefMode, Config, Home, ProjectEntry};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

pub const BLOCK_START: &str = "<!-- memorycore:v2:start -->";
pub const BLOCK_END: &str = "<!-- memorycore:v2:end -->";

#[derive(Debug, Clone, Serialize)]
pub struct AgentAdapter {
    pub id: &'static str,
    pub name: &'static str,
    pub detected: bool,
    pub config_dir: PathBuf,
    pub markdown_file: PathBuf,
    pub mcp_config_file: Option<PathBuf>,
    pub skills_dir: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
    pub plugins_dir: Option<PathBuf>,
    pub access_mode: &'static str,
    pub notes: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncAction {
    pub target: PathBuf,
    pub adapter_id: String,
    pub action: String, // "create", "update", "unchanged", "skipped_not_detected"
    pub tokens: usize,
}

/// Detect all AI coding / desktop / CLI programs present on this device.
pub fn detect_adapters(home: &Home) -> Vec<AgentAdapter> {
    let user = dirs::home_dir().unwrap_or_default();
    let appdata = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| user.join("AppData").join("Roaming"));

    let mut list = vec![
        AgentAdapter {
            id: "universal",
            name: "Universal / Any Physical or CLI Agent",
            detected: true,
            config_dir: home.instructions_dir(),
            markdown_file: home.instructions_dir().join("UNIVERSAL_AGENT.md"),
            mcp_config_file: None,
            skills_dir: None,
            rules_dir: None,
            plugins_dir: None,
            access_mode: "brief+cli",
            notes: "Canonical pointer for any future, headless, physical, or custom CLI agent.",
        },
        AgentAdapter {
            id: "codex",
            name: "ChatGPT / OpenAI Codex",
            detected: user.join(".codex").is_dir() || which_exists("codex"),
            config_dir: user.join(".codex"),
            markdown_file: user.join(".codex").join("AGENTS.md"),
            mcp_config_file: Some(user.join(".codex").join("config.toml")),
            skills_dir: Some(user.join(".codex").join("skills")),
            rules_dir: None,
            plugins_dir: Some(user.join(".codex").join("plugins")),
            access_mode: "brief+cli",
            notes: "Global Codex AGENTS.md, config.toml MCP/plugins, skills, and project overrides.",
        },
        AgentAdapter {
            id: "antigravity",
            name: "Antigravity & Gemini CLI",
            detected: user.join(".gemini").is_dir()
                || which_exists("gemini")
                || which_exists("antigravity"),
            config_dir: user.join(".gemini"),
            markdown_file: user.join(".gemini").join("GEMINI.md"),
            mcp_config_file: Some(user.join(".gemini").join("config").join("mcp_config.json")),
            skills_dir: Some(user.join(".gemini").join("config").join("skills.json")),
            rules_dir: Some(user.join(".gemini").join("config").join("rules")),
            plugins_dir: Some(user.join(".gemini").join("config").join("plugins")),
            access_mode: "brief+cli",
            notes: "Global GEMINI.md, MCP config, skills, rules, plugins, and optional slim MCP.",
        },
        AgentAdapter {
            id: "claude",
            name: "Claude Code",
            detected: user.join(".claude").is_dir()
                || user.join(".claude.json").is_file()
                || which_exists("claude"),
            config_dir: user.join(".claude"),
            markdown_file: user.join(".claude").join("CLAUDE.md"),
            mcp_config_file: Some(user.join(".claude.json")),
            skills_dir: Some(user.join(".claude").join("skills")),
            rules_dir: Some(user.join(".claude").join("rules")),
            plugins_dir: Some(user.join(".claude").join("plugins")),
            access_mode: "brief+cli",
            notes: "User-scope CLAUDE.md, skills, hooks, settings.json, and ~/.claude.json MCP servers.",
        },
        AgentAdapter {
            id: "claude_desktop",
            name: "Claude Desktop",
            detected: appdata.join("Claude").is_dir(),
            config_dir: appdata.join("Claude"),
            markdown_file: home.instructions_dir().join("CLAUDE_DESKTOP.md"),
            mcp_config_file: Some(appdata.join("Claude").join("claude_desktop_config.json")),
            skills_dir: None,
            rules_dir: None,
            plugins_dir: None,
            access_mode: "slim_mcp",
            notes: "Desktop GUI client; supports optional ultra-slim `mc mcp` (<120 tokens).",
        },
        AgentAdapter {
            id: "kimi",
            name: "Kimi Code",
            detected: user.join(".kimi").is_dir() || which_exists("kimi"),
            config_dir: user.join(".kimi"),
            markdown_file: user.join(".kimi").join("MEMORYCORE.md"),
            mcp_config_file: Some(user.join(".kimi").join("config.toml")),
            skills_dir: Some(user.join(".kimi").join("skills")),
            rules_dir: None,
            plugins_dir: None,
            access_mode: "brief+cli",
            notes: "Paired with ~/.kimi/config.toml hooks and project .kimi/AGENTS.md.",
        },
        AgentAdapter {
            id: "grok",
            name: "xAI / Grok Build",
            detected: user.join(".grok").is_dir() || which_exists("grok"),
            config_dir: user.join(".grok"),
            markdown_file: user.join(".grok").join("AGENTS.md"),
            mcp_config_file: Some(user.join(".grok").join("config.toml")),
            skills_dir: Some(user.join(".grok").join("skills")),
            rules_dir: Some(user.join(".grok").join("rules")),
            plugins_dir: None,
            access_mode: "brief+cli",
            notes: "Global ~/.grok/AGENTS.md plus project AGENTS.md/CLAUDE.md discovery.",
        },
        AgentAdapter {
            id: "hermes",
            name: "Hermes Agent (Nous Research)",
            detected: user.join(".hermes").is_dir() || which_exists("hermes"),
            config_dir: user.join(".hermes"),
            markdown_file: user.join(".hermes").join("memories").join("MEMORY.md"),
            mcp_config_file: Some(user.join(".hermes").join("config.yaml")),
            skills_dir: Some(user.join(".hermes").join("skills")),
            rules_dir: Some(user.join(".hermes").join("memories")),
            plugins_dir: None,
            access_mode: "brief+cli",
            notes: "Reads ~/.hermes/memories/MEMORY.md, USER.md, config.yaml MCPs, and project AGENTS.md/HERMES.md.",
        },
        AgentAdapter {
            id: "devin",
            name: "Devin CLI / Agent",
            detected: user.join(".devin").is_dir() || which_exists("devin"),
            config_dir: user.join(".devin"),
            markdown_file: user.join(".devin").join("AGENTS.md"),
            mcp_config_file: Some(user.join(".devin").join("config.json")),
            skills_dir: Some(user.join(".devin").join("skills")),
            rules_dir: Some(user.join(".devin").join("playbooks")),
            plugins_dir: None,
            access_mode: "brief+cli",
            notes: "Global ~/.devin/AGENTS.md, playbooks, skills, and project AGENTS.md.",
        },
        AgentAdapter {
            id: "muse",
            name: "Muse Local Agent Harness",
            detected: user.join(".muse").is_dir() || which_exists("muse"),
            config_dir: user.join(".muse"),
            markdown_file: user.join(".muse").join("AGENTS.md"),
            mcp_config_file: Some(user.join(".muse").join("mcp.json")),
            skills_dir: Some(user.join(".muse").join("skills")),
            rules_dir: Some(user.join(".muse").join("rules")),
            plugins_dir: None,
            access_mode: "brief+cli",
            notes: "Local Muse harness instructions, skills, and optional MCP registry.",
        },
        AgentAdapter {
            id: "opencode",
            name: "OpenCode / DeepSeek Agents",
            detected: user.join(".config").join("opencode").is_dir() || which_exists("opencode"),
            config_dir: user.join(".config").join("opencode"),
            markdown_file: user.join(".config").join("opencode").join("AGENTS.md"),
            mcp_config_file: Some(user.join(".config").join("opencode").join("opencode.json")),
            skills_dir: Some(user.join(".config").join("opencode").join("skills")),
            rules_dir: None,
            plugins_dir: Some(user.join(".config").join("opencode").join("plugins")),
            access_mode: "brief+cli",
            notes: "Global ~/.config/opencode/AGENTS.md, opencode.json, skills, and plugins.",
        },
        AgentAdapter {
            id: "cursor",
            name: "Cursor",
            detected: user.join(".cursor").is_dir() || which_exists("cursor"),
            config_dir: user.join(".cursor"),
            markdown_file: user.join(".cursor").join("rules").join("memorycore.mdc"),
            mcp_config_file: Some(user.join(".cursor").join("mcp.json")),
            skills_dir: Some(user.join(".cursor").join("skills")),
            rules_dir: Some(user.join(".cursor").join("rules")),
            plugins_dir: None,
            access_mode: "brief+cli",
            notes: "User Cursor rules pointer file and ~/.cursor/mcp.json.",
        },
        AgentAdapter {
            id: "windsurf",
            name: "Windsurf",
            detected: user.join(".codeium").join("windsurf").is_dir(),
            config_dir: user.join(".codeium").join("windsurf"),
            markdown_file: user
                .join(".codeium")
                .join("windsurf")
                .join("memories")
                .join("global_rules.md"),
            mcp_config_file: Some(
                user.join(".codeium")
                    .join("windsurf")
                    .join("mcp_config.json"),
            ),
            skills_dir: Some(user.join(".codeium").join("windsurf").join("skills")),
            rules_dir: Some(user.join(".codeium").join("windsurf").join("memories")),
            plugins_dir: None,
            access_mode: "brief+cli",
            notes: "Windsurf global rules markdown pointer and mcp_config.json.",
        },
        AgentAdapter {
            id: "aider",
            name: "Aider CLI",
            detected: user.join(".aider").is_dir()
                || user.join(".aider.conf.yml").is_file()
                || which_exists("aider"),
            config_dir: user.join(".aider"),
            markdown_file: user.join(".aider").join("CONVENTIONS.md"),
            mcp_config_file: Some(user.join(".aider.conf.yml")),
            skills_dir: None,
            rules_dir: None,
            plugins_dir: None,
            access_mode: "brief+cli",
            notes: "Aider conventions markdown pointer and ~/.aider.conf.yml.",
        },
        AgentAdapter {
            id: "cline",
            name: "Cline / Roo Code",
            detected: user.join(".cline").is_dir() || user.join(".roo").is_dir(),
            config_dir: if user.join(".cline").is_dir() {
                user.join(".cline")
            } else {
                user.join(".roo")
            },
            markdown_file: if user.join(".cline").is_dir() {
                user.join(".cline").join("rules").join("memorycore.md")
            } else {
                user.join(".roo").join("rules").join("memorycore.md")
            },
            mcp_config_file: Some(user.join(".cline").join("cline_mcp_settings.json")),
            skills_dir: None,
            rules_dir: Some(user.join(".cline").join("rules")),
            plugins_dir: None,
            access_mode: "brief+cli",
            notes: "Cline / Roo Code rules markdown pointer and MCP settings.",
        },
        AgentAdapter {
            id: "copilot",
            name: "GitHub Copilot CLI / Agent",
            detected: user.join(".copilot").is_dir() || which_exists("gh-copilot"),
            config_dir: user.join(".copilot"),
            markdown_file: user.join(".copilot").join("copilot-instructions.md"),
            mcp_config_file: Some(user.join(".copilot").join("mcp-config.json")),
            skills_dir: Some(user.join(".copilot").join("skills")),
            rules_dir: None,
            plugins_dir: None,
            access_mode: "brief+cli",
            notes: "GitHub Copilot CLI/agent instruction pointer and MCP config.",
        },
    ];

    // Also detect EasyCLIProxyAPI Antigravity bridge profile on Windows if installed.
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let ecpa = PathBuf::from(local_app)
            .join("Packages")
            .join("OpenAI.Codex_2p2nqsd0c76g0")
            .join("LocalCache")
            .join("Local")
            .join("Programs")
            .join("EasyCLIProxyAPI");
        if let Ok(rd) = fs::read_dir(&ecpa) {
            for entry in rd.flatten() {
                let gem_dir = entry
                    .path()
                    .join("antigravity-bridge")
                    .join("profile")
                    .join("gemini");
                if gem_dir.is_dir() {
                    list.push(AgentAdapter {
                        id: "antigravity_bridge",
                        name: "Antigravity (EasyCLIProxyAPI Bridge)",
                        detected: true,
                        config_dir: gem_dir.clone(),
                        markdown_file: gem_dir
                            .join("config")
                            .join("rules")
                            .join("06-memorycore-v2.md"),
                        mcp_config_file: Some(gem_dir.join("config").join("mcp_config.json")),
                        skills_dir: Some(gem_dir.join("config").join("skills.json")),
                        rules_dir: Some(gem_dir.join("config").join("rules")),
                        plugins_dir: Some(gem_dir.join("config").join("plugins")),
                        access_mode: "brief+cli",
                        notes: "Thin pointer rule in Antigravity CPA bridge config/rules.",
                    });
                }
            }
        }
    }
    list
}

/// Ultra-compact managed global pointer (~84 tokens total vs 468 tokens for always-on MCP!).
pub fn render_global_pointer(home: &Home) -> String {
    format!(
        "{BLOCK_START}\n\
         MemoryCore (`{}`): read `briefs/<slug>.md` & `instructions/USER_PREFS.md` at start (0 tool calls). Deep recall/save on demand via `mc recall \"<q>\"`, `mc brief`, `mc save -s \"<subj>\" -m \"<sum>\"`, `mc proposals`. Sensitive (`pointer_only`) projects stay encrypted-only.\n\
         {BLOCK_END}",
        home.root.display(),
    )
}

/// Ultra-compact per-project managed pointer (~28 tokens total; never reveals sensitive memory).
pub fn render_project_pointer(home: &Home, proj: &ProjectEntry) -> String {
    match proj.brief_mode {
        BriefMode::Compiled => {
            let brief = home.brief_path_for_slug(&proj.slug);
            format!(
                "{BLOCK_START}\n\
                 MemoryCore (`{}`): read static brief `{}` when orienting; deep search via `mc recall \"<query>\"` and save settled decisions via `mc save -s \"<subject>\" -m \"<summary>\"`.\n\
                 {BLOCK_END}",
                proj.slug,
                brief.display(),
            )
        }
        BriefMode::PointerOnly => {
            format!(
                "{BLOCK_START}\n\
                 MemoryCore (`{}`, `pointer_only`): no plaintext brief is generated for this sensitive project; query encrypted memory on demand via `mc recall \"<query>\"`.\n\
                 {BLOCK_END}",
                proj.slug,
            )
        }
    }
}

/// Non-destructively insert or update ONLY the fenced `<!-- memorycore:v2:start/end -->` block.
/// Preserves 100% of user-written content outside the markers.
pub fn upsert_managed_block(existing: &str, block: &str) -> String {
    if let (Some(start), Some(end)) = (existing.find(BLOCK_START), existing.find(BLOCK_END))
        && end >= start
    {
        let after_end = end + BLOCK_END.len();
        let mut out = String::with_capacity(existing.len() + block.len());
        out.push_str(&existing[..start]);
        out.push_str(block);
        out.push_str(&existing[after_end..]);
        return out;
    }
    if existing.trim().is_empty() {
        format!("{block}\n")
    } else {
        format!("{}\n\n{block}\n", existing.trim_end())
    }
}

/// Sync thin MemoryCore markdown pointers across detected AI programs.
/// Respects `dry_run`: when `true`, inspects and plans without modifying any external file.
pub fn sync_global_adapters(
    home: &Home,
    include_undetected: bool,
    only_ids: Option<&[String]>,
    dry_run: bool,
) -> McResult<Vec<SyncAction>> {
    let adapters = detect_adapters(home);
    let block = render_global_pointer(home);
    let block_tokens = crate::format::estimate_tokens(&block);
    let mut actions = Vec::new();

    for ad in adapters {
        if let Some(filter) = only_ids
            && !filter.iter().any(|f| f.eq_ignore_ascii_case(ad.id))
        {
            continue;
        }
        if !ad.detected && !include_undetected {
            actions.push(SyncAction {
                target: ad.markdown_file,
                adapter_id: ad.id.to_owned(),
                action: "skipped_not_detected".into(),
                tokens: 0,
            });
            continue;
        }
        let existed = ad.markdown_file.is_file();
        let before = if existed {
            fs::read_to_string(&ad.markdown_file)?
        } else {
            String::new()
        };
        let after = upsert_managed_block(&before, &block);
        let status = if before == after {
            "unchanged"
        } else if existed {
            "update"
        } else {
            "create"
        };
        if !dry_run && status != "unchanged" {
            atomic_write(&ad.markdown_file, after.as_bytes())?;
        }
        actions.push(SyncAction {
            target: ad.markdown_file,
            adapter_id: ad.id.to_owned(),
            action: status.into(),
            tokens: block_tokens,
        });
    }
    Ok(actions)
}

/// Sync a compact MemoryCore pointer block into a project's `AGENTS.md` (NEVER touching `README.md`!).
pub fn sync_project_instruction(
    home: &Home,
    proj: &ProjectEntry,
    dry_run: bool,
) -> McResult<SyncAction> {
    let proj_dir = PathBuf::from(&proj.path);
    let target = proj_dir.join("AGENTS.md");
    let block = render_project_pointer(home, proj);
    let tokens = crate::format::estimate_tokens(&block);
    let existed = target.is_file();
    let before = if existed {
        fs::read_to_string(&target)?
    } else {
        String::new()
    };
    let after = upsert_managed_block(&before, &block);
    let status = if before == after {
        "unchanged"
    } else if existed {
        "update"
    } else {
        "create"
    };
    if !dry_run && status != "unchanged" {
        atomic_write(&target, after.as_bytes())?;
    }
    Ok(SyncAction {
        target,
        adapter_id: format!("project:{}", proj.slug),
        action: status.into(),
        tokens,
    })
}

pub fn sync_all_project_instructions(
    home: &Home,
    cfg: &Config,
    dry_run: bool,
) -> McResult<Vec<SyncAction>> {
    let mut actions = Vec::new();
    for proj in cfg.projects.values() {
        if Path::new(&proj.path).is_dir() {
            actions.push(sync_project_instruction(home, proj, dry_run)?);
        }
    }
    Ok(actions)
}

fn which_exists(cmd: &str) -> bool {
    let Ok(path_var) = std::env::var("PATH") else {
        return false;
    };
    let exts: &[&str] = if cfg!(windows) {
        &["", ".exe", ".cmd", ".bat"]
    } else {
        &[""]
    };
    for dir in std::env::split_paths(&path_var) {
        for ext in exts {
            if dir.join(format!("{cmd}{ext}")).is_file() {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upsert_managed_block_preserves_user_markdown_and_is_idempotent() {
        let orig = "# My Project Rules\n\nNever edit README.md.\n";
        let block = format!("{BLOCK_START}\nPointer v1\n{BLOCK_END}");
        let once = upsert_managed_block(orig, &block);
        assert!(once.contains("# My Project Rules"));
        assert!(once.contains("Never edit README.md."));
        assert!(once.contains("Pointer v1"));
        assert_eq!(upsert_managed_block(&once, &block), once);

        let block2 = format!("{BLOCK_START}\nPointer v2\n{BLOCK_END}");
        let updated = upsert_managed_block(&once, &block2);
        assert!(updated.contains("Never edit README.md."));
        assert!(!updated.contains("Pointer v1"));
        assert!(updated.contains("Pointer v2"));
    }

    #[test]
    fn global_pointer_is_far_smaller_than_v1_mcp_schema() {
        let home = Home {
            root: PathBuf::from(r"C:\MemoryCore"),
        };
        let ptr = render_global_pointer(&home);
        let toks = crate::format::estimate_tokens(&ptr);
        assert!(
            toks < 100,
            "global pointer should stay tiny, got {toks} tokens"
        );
    }

    #[test]
    fn adapter_registry_covers_all_requested_ai_ecosystems() {
        let tmp = std::env::temp_dir().join(format!("mc_ad_cov_{}", uuid::Uuid::new_v4().simple()));
        let home = Home::open(tmp.clone()).unwrap();
        let ids: Vec<&str> = detect_adapters(&home).into_iter().map(|a| a.id).collect();
        for required in [
            "codex",
            "antigravity",
            "claude",
            "kimi",
            "grok",
            "hermes",
            "devin",
            "muse",
            "opencode",
            "cursor",
            "windsurf",
            "aider",
            "cline",
            "copilot",
            "universal",
        ] {
            assert!(ids.contains(&required), "missing adapter {required}");
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}
