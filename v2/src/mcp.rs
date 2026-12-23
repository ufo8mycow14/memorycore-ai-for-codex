//! Optional ultra-slim MCP stdio server (`mc mcp`) strictly for no-shell / GUI AI clients.
//! Tool schema is kept strictly under 120 tokens (75% smaller than v1.6's 468 tokens) and
//! outputs ultra-terse plain text rather than verbose JSON.
use crate::brief::{BriefSource, brief_memories, compile_project_brief, compile_user_prefs_brief};
use crate::format::{format_brief_text, format_proposals_text, recall_packet};
use crate::home::{Config, Home};
use crate::semantic::SemanticEngine;
use crate::vault::Vault;
use crate::{DEFAULT_BRIEF_TOKENS, McResult, VERSION};
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};

const MAX_FRAME_BYTES: usize = 1024 * 1024;

fn next_frame(
    input: &mut impl BufRead,
    buffer: &mut Vec<u8>,
) -> io::Result<Option<Result<Value, &'static str>>> {
    loop {
        buffer.clear();
        let count = input
            .by_ref()
            .take((MAX_FRAME_BYTES + 1) as u64)
            .read_until(b'\n', buffer)?;
        if count == 0 {
            return Ok(None);
        }
        if buffer.last() == Some(&b'\n') {
            buffer.pop();
        } else if count > MAX_FRAME_BYTES {
            input.skip_until(b'\n')?;
            return Ok(Some(Err("Frame exceeds 1 MiB")));
        }
        if !buffer.iter().all(u8::is_ascii_whitespace) {
            return Ok(Some(
                serde_json::from_slice(buffer).map_err(|_| "Invalid JSON"),
            ));
        }
    }
}

pub fn slim_tool_schema() -> Value {
    json!({
        "name": "mc",
        "description": "Project memory; rollover via turn",
        "inputSchema": {
            "type": "object",
            "required": ["a"],
            "properties": {
                "a": {"enum": ["brief","recall","save","proposals","accept","reject","status","rollover"]},
                "turn": {"type": "object"},
                "p": {"type": "string"},
                "q": {"type": "string"},
                "s": {"type": "string"},
                "m": {"type": "string"},
                "k": {"type": "string"},
                "id": {"type": "string"},
                "d": {"type": "string"},
                "pin": {"type": "boolean"},
                "prefs": {"type": "boolean"},
                "t": {"type": "integer"}
            }
        }
    })
}

fn valid_arguments(args: &Value) -> bool {
    let Some(fields) = args.as_object() else {
        return false;
    };
    let required: &[&str] = match args.get("a").and_then(Value::as_str) {
        Some("rollover") => {
            return args["turn"].is_object()
                && fields
                    .keys()
                    .all(|key| matches!(key.as_str(), "a" | "turn" | "p"))
                && fields.get("p").is_none_or(Value::is_string);
        }
        Some("brief" | "proposals" | "status") => &[],
        Some("recall") => &["q"],
        Some("save") => &["s", "m"],
        Some("accept" | "reject") => &["id", "d"],
        _ => return false,
    };
    !(fields.contains_key("p") && args.get("prefs") == Some(&Value::Bool(true)))
        && required.iter().all(|key| {
            args.get(*key)
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty())
        })
        && fields.iter().all(|(key, value)| match key.as_str() {
            "a" | "p" | "s" | "m" | "k" | "id" | "d" | "q" => value.is_string(),
            "pin" | "prefs" => value.is_boolean(),
            "t" => value.is_u64(),
            _ => false,
        })
}

pub fn serve_stdio(home: Home, default_project: Option<PathBuf>) -> McResult<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut engine = SemanticEngine::new(home.models_dir(), home.bin_dir());
    let launch_project = default_project
        .or_else(|| std::env::current_dir().ok())
        .ok_or("project path required when starting MCP")?;
    let mut startup_config = home.load_config()?;
    let project_root = home.resolve_project_root(&launch_project, &startup_config)?;
    let bound_project = home.ensure_project_registered(&mut startup_config, &project_root, None)?;

    let mut input = stdin.lock();
    let mut buffer = Vec::new();
    while let Some(frame) = next_frame(&mut input, &mut buffer)? {
        let resp = match frame {
            Ok(message) => handle_bound_message(&home, Some(&bound_project), &mut engine, &message),
            Err(reason) => {
                Some(json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":reason}}))
            }
        };
        if let Some(r) = resp {
            writeln!(out, "{}", serde_json::to_string(&r)?)?;
            out.flush()?;
        }
    }
    engine.unload();
    Ok(())
}

pub fn handle_message(
    home: &Home,
    default_project: Option<&Path>,
    engine: &mut SemanticEngine,
    msg: &Value,
) -> Option<Value> {
    let needs_project = msg.get("method").and_then(Value::as_str) == Some("tools/call")
        && msg
            .pointer("/params/arguments/prefs")
            .and_then(Value::as_bool)
            != Some(true);
    let bound_project = needs_project
        .then(|| {
            (|| -> McResult<crate::home::ProjectEntry> {
                let raw_project = default_project
                    .map(PathBuf::from)
                    .or_else(|| std::env::current_dir().ok())
                    .ok_or("project path required")?;
                let mut cfg = home.load_config()?;
                let root = home.resolve_project_root(&raw_project, &cfg)?;
                home.ensure_project_registered(&mut cfg, &root, None)
            })()
            .ok()
        })
        .flatten();
    handle_bound_message(home, bound_project.as_ref(), engine, msg)
}

fn handle_bound_message(
    home: &Home,
    default_project: Option<&crate::home::ProjectEntry>,
    engine: &mut SemanticEngine,
    msg: &Value,
) -> Option<Value> {
    if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || !msg["method"].is_string()
        || msg
            .get("id")
            .is_some_and(|id| !id.is_string() && !id.is_i64() && !id.is_u64())
    {
        return Some(
            json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid request"}}),
        );
    }
    let method = msg["method"].as_str()?;
    let id = msg.get("id")?;
    let params = &msg["params"];

    let result = match method {
        "initialize" => {
            let pv = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .filter(|version| {
                    matches!(
                        *version,
                        "2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25"
                    )
                })
                .unwrap_or("2025-06-18");
            Ok(json!({
                "protocolVersion": pv,
                "serverInfo": {"name": "memorycore-v2", "version": VERSION},
                "capabilities": {"tools": {}}
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": [slim_tool_schema()]})),
        "tools/call" if params["name"] != "mc" || !valid_arguments(&params["arguments"]) => {
            Err((-32602, "Unknown tool or invalid arguments".to_owned()))
        }
        "tools/call" => match dispatch_tool(home, default_project, engine, &params["arguments"]) {
            Ok(text) => Ok(json!({"content": [{"type": "text", "text": text}]})),
            Err(e) => Ok(
                json!({"isError": true, "content": [{"type": "text", "text": format!("error: {e}")}]}),
            ),
        },
        _ => Err((-32601, "Method not found".to_owned())),
    };

    Some(match result {
        Ok(res) => json!({"jsonrpc": "2.0", "id": id, "result": res}),
        Err((code, message)) => {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
        }
    })
}

fn dispatch_tool(
    home: &Home,
    default_project: Option<&crate::home::ProjectEntry>,
    engine: &mut SemanticEngine,
    args: &Value,
) -> McResult<String> {
    let action = args
        .get("a")
        .and_then(Value::as_str)
        .ok_or("missing action 'a'")?;
    let prefs = args.get("prefs").and_then(Value::as_bool).unwrap_or(false);
    let cfg: Config = home.load_config()?;

    let (vdir, scope, proj_entry) = if prefs {
        let (d, s) = home.prefs_vault_dir();
        (d, s, None)
    } else {
        let bound_project = default_project.ok_or("MCP project binding is unavailable")?;
        if matches!(action, "save" | "accept" | "reject") {
            home.current_registration(&cfg, bound_project)?;
        }
        let root = PathBuf::from(&bound_project.path);
        if let Some(requested_path) = args.get("p").and_then(Value::as_str) {
            let requested_root = home.resolve_project_root(Path::new(requested_path), &cfg)?;
            if crate::home::normalize_path_key(&requested_root)
                != crate::home::normalize_path_key(&root)
            {
                return Err("MCP project path is outside this host's bound project".into());
            }
        }
        if action == "rollover" {
            let current = home.current_registration(&cfg, bound_project)?;
            return crate::rollover::mcp(home, current, &args["turn"]);
        }
        let entry = bound_project.clone();
        let (d, s) = home.vault_dir_for_entry(&entry);
        (d, s, Some(entry))
    };

    let vault = Vault::open(vdir, scope)?;
    match action {
        "status" => {
            let st = vault.stats()?;
            Ok(format!(
                "mc v{VERSION} | enc={} | curated={} (pin={}) | cap={} ({} chats) | props={} | db={}KB",
                st.encrypted,
                st.curated_active,
                st.curated_pinned,
                st.captured_events,
                st.captured_chats,
                st.pending_proposals,
                st.db_bytes / 1024
            ))
        }
        "brief" => {
            let started = std::time::Instant::now();
            let budget = args
                .get("t")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .unwrap_or(DEFAULT_BRIEF_TOKENS);
            let source = proj_entry
                .as_ref()
                .map_or(BriefSource::Preferences, |entry| {
                    BriefSource::Project(Path::new(&entry.path))
                });
            let (pinned, recent) = brief_memories(&vault, source)?;
            let chats = if prefs {
                Vec::new()
            } else {
                vault.recent_captured(4, 150)?
            };
            let st = vault.stats()?;
            let name = proj_entry
                .as_ref()
                .map(|e| e.slug.as_str())
                .unwrap_or("user_preferences");
            let output = format_brief_text(
                name,
                &pinned,
                &recent,
                &chats,
                st.pending_proposals.max(0) as usize,
                budget,
            );
            vault.observe_retrieval("mcp_brief", "", &output, started);
            Ok(output)
        }
        "recall" => {
            let started = std::time::Instant::now();
            let q = args
                .get("q")
                .and_then(Value::as_str)
                .ok_or("missing query 'q'")?;
            let budget = args.get("t").and_then(Value::as_u64).map(|v| v as usize);
            let (mut cur, mode) = vault.recall_curated(q, 8, Some(engine))?;
            if let Some(entry) = proj_entry.as_ref() {
                vault.guard_recall_sources(&mut cur, Path::new(&entry.path))?;
            }
            let cap = if prefs {
                Vec::new()
            } else {
                vault.search_captured(q, 5, 220)?
            };
            let output = recall_packet(q, &mode, &cur, &cap, budget);
            vault.observe_retrieval("mcp_recall", &mode, &output, started);
            Ok(output)
        }
        "save" => {
            let subj = args
                .get("s")
                .and_then(Value::as_str)
                .ok_or("missing subject 's'")?;
            let summ = args
                .get("m")
                .and_then(Value::as_str)
                .ok_or("missing summary 'm'")?;
            let kw = args.get("k").and_then(Value::as_str).unwrap_or("");
            let pin = args.get("pin").and_then(Value::as_bool).unwrap_or(false);
            let rec = vault.save_memory(
                "semantic",
                subj,
                summ,
                kw,
                pin,
                "curated",
                Some(engine),
                cfg.max_rolling_backups,
            )?;
            if let Some(entry) = proj_entry.as_ref() {
                compile_project_brief(home, &cfg, entry)?;
            } else {
                compile_user_prefs_brief(home)?;
            }
            Ok(format!("saved M:{} ({})", &rec.memory_id[..8], rec.subject))
        }
        "proposals" => {
            let list = vault.list_proposals("pending", 10)?;
            Ok(format_proposals_text(&list))
        }
        "accept" => {
            let pid = args
                .get("id")
                .and_then(Value::as_str)
                .ok_or("missing proposal 'id'")?;
            let digest = args
                .get("d")
                .and_then(Value::as_str)
                .ok_or("missing review_digest 'd'")?;
            let pin = args.get("pin").and_then(Value::as_bool).unwrap_or(false);
            let rec =
                vault.accept_proposal(pid, digest, pin, Some(engine), cfg.max_rolling_backups)?;
            if let Some(entry) = proj_entry.as_ref() {
                compile_project_brief(home, &cfg, entry)?;
            } else {
                compile_user_prefs_brief(home)?;
            }
            Ok(format!(
                "accepted -> M:{} ({})",
                &rec.memory_id[..8],
                rec.subject
            ))
        }
        "reject" => {
            let pid = args
                .get("id")
                .and_then(Value::as_str)
                .ok_or("missing proposal 'id'")?;
            let digest = args
                .get("d")
                .and_then(Value::as_str)
                .ok_or("missing review_digest 'd'")?;
            vault.reject_proposal(pid, digest)?;
            Ok(format!("rejected P:{pid}"))
        }
        _ => Err("unsupported action".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{EvidenceDraft, MemoryWrite};
    use crate::format::estimate_tokens;

    #[test]
    fn slim_mcp_schema_is_strictly_under_120_tokens() {
        let s = serde_json::to_string(&slim_tool_schema()).unwrap();
        let toks = estimate_tokens(&s);
        assert!(
            toks <= 120,
            "slim MCP schema grew to {toks} tokens ({} bytes)",
            s.len()
        );
    }

    #[test]
    fn rollover_mcp_routes_only_in_the_current_project() {
        let tmp = std::env::temp_dir().join(format!("mc-turn-{}", uuid::Uuid::new_v4()));
        let home = Home::open(tmp.join("store")).unwrap();
        let project = tmp.join("editor");
        std::fs::create_dir_all(&project).unwrap();
        let mut cfg = home.load_config().unwrap();
        let entry = home
            .ensure_project_registered(&mut cfg, &project, None)
            .unwrap();
        let mut engine = SemanticEngine::new(home.models_dir(), home.bin_dir());
        let mut invoke = |args: Value| {
            let msg = json!({"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mc", "arguments":args}});
            handle_bound_message(&home, Some(&entry), &mut engine, &msg).unwrap()
        };
        let decode = |reply: Value| -> Value {
            serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
        };
        let mut args = json!({"a":"rollover", "turn":{"op":"prompt", "client":"demo", "session_id":"source", "turn_id":"a", "prompt":"Debug the editor"}});
        args["prefs"] = json!(true);
        assert_eq!(invoke(args.clone())["error"]["code"], -32602);
        args.as_object_mut().unwrap().remove("prefs");
        args["p"] = json!(home.root);
        assert_eq!(invoke(args.clone())["result"]["isError"], true);
        args.as_object_mut().unwrap().remove("p");
        assert_eq!(decode(invoke(args.clone()))["turn"], 1);
        args["turn"]["turn_id"] = json!("b");
        args["turn"]["prompt"] = json!("Unrelated question: baking");
        let split = decode(invoke(args));
        assert_eq!(split["action"], "handoff");
        let ticket = &split["handoff_id"];
        let start = json!({"a":"rollover", "turn":{"op":"resume", "client":"demo", "ticket":ticket, "session_id":"fresh"}});
        let claimed = decode(invoke(start.clone()));
        assert_eq!(claimed["prompt"], "Unrelated question: baking");
        assert_eq!(claimed["untrusted_context"], json!([]));
        assert_eq!(invoke(start)["result"]["isError"], true);
        std::fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn mcp_rejects_cross_project_scope() {
        let tmp =
            std::env::temp_dir().join(format!("mc-mcp-scope-{}", uuid::Uuid::new_v4().simple()));
        let home = Home::open(tmp.join("home")).unwrap();
        let bound_project = tmp.join("bound-project");
        let other_project = tmp.join("other-project");
        std::fs::create_dir_all(&bound_project).unwrap();
        std::fs::create_dir_all(&other_project).unwrap();
        let mut cfg = home.load_config().unwrap();
        let bound_entry = home
            .ensure_project_registered(&mut cfg, &bound_project, None)
            .unwrap();
        home.ensure_project_registered(&mut cfg, &other_project, None)
            .unwrap();
        let mut engine = SemanticEngine::new(home.models_dir(), home.bin_dir());

        let err = dispatch_tool(
            &home,
            Some(&bound_entry),
            &mut engine,
            &json!({"a":"recall","p":other_project,"q":"private"}),
        )
        .unwrap_err();

        assert!(
            err.to_string()
                .contains("outside this host's bound project")
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mcp_uses_its_bound_project_when_request_omits_project() {
        let tmp =
            std::env::temp_dir().join(format!("mc-mcp-default-{}", uuid::Uuid::new_v4().simple()));
        let home = Home::open(tmp.join("home")).unwrap();
        let bound_project = tmp.join("bound-project");
        std::fs::create_dir_all(&bound_project).unwrap();
        let mut cfg = home.load_config().unwrap();
        let entry = home
            .ensure_project_registered(&mut cfg, &bound_project, None)
            .unwrap();
        let (dir, scope) = home.vault_dir_for_entry(&entry);
        let vault = Vault::open(dir, scope).unwrap();
        let mut engine = SemanticEngine::new(home.models_dir(), home.bin_dir());
        vault
            .save_memory(
                "semantic",
                "Host decision",
                "The host project uses violet as its sample colour.",
                "",
                true,
                "test",
                Some(&mut engine),
                1,
            )
            .unwrap();
        cfg.projects.get_mut(&entry.slug).unwrap().vault_id = "changed-after-startup".into();
        home.save_config(&cfg).unwrap();

        let output = dispatch_tool(
            &home,
            Some(&entry),
            &mut engine,
            &json!({"a":"recall","q":"violet"}),
        )
        .unwrap();

        assert!(output.contains("sample colour"));
        let unchanged = vault.stats().unwrap().curated_active;
        for action in ["save", "accept", "reject"] {
            let problem = dispatch_tool(
                &home,
                Some(&entry),
                &mut engine,
                &json!({"a":action,"s":"New project","m":"Do not mix scopes"}),
            )
            .unwrap_err();
            assert!(problem.to_string().contains("registration changed"));
        }
        assert_eq!(vault.stats().unwrap().curated_active, unchanged);
        assert!(compile_project_brief(&home, &cfg, &entry).is_err());
        assert!(!home.brief_path_for_slug(&entry.slug).exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mcp_recall_withholds_summary_when_linked_file_changed() {
        let tmp = std::env::temp_dir().join(format!(
            "mc-mcp-freshness-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home = Home::open(tmp.join("home")).unwrap();
        let project = tmp.join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("decision.md"), "BlueWidget deadline is April.").unwrap();
        let mut cfg = home.load_config().unwrap();
        let entry = home
            .ensure_project_registered(&mut cfg, &project, None)
            .unwrap();
        let (dir, scope) = home.vault_dir_for_entry(&entry);
        let vault = Vault::open(dir, scope).unwrap();
        vault
            .save_with_evidence(
                &MemoryWrite {
                    kind: "decision".into(),
                    subject: "BlueWidget deadline is April".into(),
                    summary: "BlueWidget deadline is April.".into(),
                    keywords: "BlueWidget".into(),
                    pinned: true,
                    source: "test".into(),
                    evidence: Some(EvidenceDraft::LocalFile {
                        relative_path: "decision.md".into(),
                        expected_sha256: None,
                    }),
                    supersedes: None,
                },
                None,
                0,
                &project,
            )
            .unwrap();
        std::fs::write(project.join("decision.md"), "BlueWidget deadline is May.").unwrap();
        let mut engine = SemanticEngine::new(home.models_dir(), home.bin_dir());

        let output = dispatch_tool(
            &home,
            Some(&entry),
            &mut engine,
            &json!({"a":"recall","q":"BlueWidget"}),
        )
        .unwrap();

        assert!(output.contains("Linked source evidence is stale or unavailable"));
        assert!(output.contains("M:"));
        assert!(!output.contains("BlueWidget deadline is April"));
        let brief = dispatch_tool(&home, Some(&entry), &mut engine, &json!({"a":"brief"})).unwrap();
        assert!(brief.contains("Memory requires source review"));
        assert!(!brief.contains("BlueWidget"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn explicit_global_preferences_save_refreshes_the_compiled_preferences_file() {
        let tmp =
            std::env::temp_dir().join(format!("mc-mcp-prefs-{}", uuid::Uuid::new_v4().simple()));
        let home = Home::open(tmp.join("home")).unwrap();
        let bound_project = tmp.join("bound-project");
        std::fs::create_dir_all(&bound_project).unwrap();
        let mut cfg = home.load_config().unwrap();
        let binding = home
            .ensure_project_registered(&mut cfg, &bound_project, None)
            .unwrap();
        let mut engine = SemanticEngine::new(home.models_dir(), home.bin_dir());

        dispatch_tool(
            &home,
            Some(&binding),
            &mut engine,
            &json!({
                "a":"save",
                "prefs":true,
                "s":"Preferred format",
                "m":"Synthetic global preference uses compact paragraphs."
            }),
        )
        .unwrap();

        let prefs = std::fs::read_to_string(home.instructions_dir().join("USER_PREFS.md")).unwrap();
        assert!(prefs.contains("compact paragraphs"));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
