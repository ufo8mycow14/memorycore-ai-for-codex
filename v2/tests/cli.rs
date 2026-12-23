#![cfg(windows)]

use serde_json::Value;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::{env, fs};

fn mc(home: &Path, project: &Path, args: &[&str]) -> String {
    let result = Command::new(env!("CARGO_BIN_EXE_mc"))
        .current_dir(project)
        .arg("--home")
        .arg(home)
        .args(args)
        .output()
        .expect("run synthetic CLI");
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

#[test]
fn rollover_hooks_and_claims_stay_bound_to_the_host_project_and_chat() {
    use serde_json::json;
    let fixture = env::temp_dir().join(format!("mc-rollover-{}", uuid::Uuid::new_v4()));
    let home = fixture.join("store");
    let project = fixture.join("sample");
    let other = fixture.join("other");
    for path in [&project, &other] {
        fs::create_dir_all(path).unwrap();
        mc(&home, path, &["init", "--pointer-only"]);
    }
    let run = |path: &Path, client: &str, args: &[&str], input: Value| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mc"))
            .current_dir(path)
            .arg("--home")
            .arg(&home)
            .args(["rollover", "--client", client])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if !input.is_null() {
            serde_json::to_writer(child.stdin.take().unwrap(), &input).unwrap();
        }
        let result = child.wait_with_output().unwrap();
        if !result.status.success() {
            assert!(result.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&result.stderr).contains("private-example"));
            return None;
        }
        Some(serde_json::from_slice::<Value>(&result.stdout).unwrap())
    };
    let hook = |session: &str, prompt: &str, assist: bool| {
        let args: &[&str] = if assist {
            &["--hook", "--assist"]
        } else {
            &["--hook"]
        };
        run(
            &project,
            "codex",
            args,
            json!({
                "cwd":project, "hook_event_name":"UserPromptSubmit", "session_id":session,
                "turn_id":uuid::Uuid::new_v4().to_string(), "prompt":prompt
            }),
        )
        .unwrap()
    };
    let pending = "New topic: private-example\nPreserve line breaks.";
    assert_eq!(hook("old", "Debug Rust code", false), json!({}));
    let stopped = hook("old", pending, false);
    assert_eq!(stopped["decision"], "block");
    assert!(!stopped.to_string().contains("private-example"));
    let ticket = stopped["reason"]
        .as_str()
        .unwrap()
        .split_whitespace()
        .last()
        .unwrap();
    let marker = format!("MemoryCore resume {ticket}");
    let resume = |path: &Path, client: &str, session: &str| {
        run(
            path,
            client,
            &["--resume", ticket, "--session", session],
            Value::Null,
        )
    };
    assert!(resume(&other, "codex", "new").is_none());
    assert!(resume(&project, "other", "new").is_none());
    assert!(resume(&project, "codex", "old").is_none());
    mc(
        &home,
        &project,
        &[
            "chat-policy",
            "--client",
            "codex",
            "--chat",
            "excluded",
            "--exclude",
        ],
    );
    assert!(resume(&project, "codex", "excluded").is_none());
    assert_eq!(hook("busy", "Working here", false), json!({}));
    assert!(resume(&project, "codex", "busy").is_none());
    let instruction = hook("new", &marker, false);
    assert!(
        instruction["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("--session new")
    );
    assert!(!instruction.to_string().contains("private-example"));
    let claimed = resume(&project, "codex", "new").unwrap();
    assert_eq!(claimed["prompt"], pending);
    assert_eq!(claimed["untrusted_context"], json!([]));
    assert!(resume(&project, "codex", "again").is_none());
    let follow = run(
        &project,
        "codex",
        &[],
        json!({"session_id":"new", "turn_id":"next", "prompt":"Go on"}),
    )
    .unwrap();
    assert_eq!(follow["turn"], 2);
    let assisted = hook("busy", pending, true);
    assert!(
        assisted["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("Stop before answering")
    );
    assert!(!assisted.to_string().contains("private-example"));
    for flag in ["--exclude", "--include"] {
        mc(
            &home,
            &project,
            &["chat-policy", "--client", "codex", "--chat", "busy", flag],
        );
    }
    assert_eq!(hook("busy", "Start again", false), json!({}));
    assert!(
        run(
            &project,
            "codex",
            &[],
            json!({"session_id":"busy", "turn_id":"bad", "prompt":"private-example", "cwd":other})
        )
        .is_none()
    );
    assert_eq!(fs::read_dir(home.join("briefs")).unwrap().count(), 0);
    fs::remove_dir_all(fixture).unwrap();
}

#[test]
fn review_is_private_scoped_paginated_and_read_only() {
    let fixture = env::temp_dir().join(format!("mc-review-{}", uuid::Uuid::new_v4()));
    let home = fixture.join("store");
    let project = fixture.join("sample-app");
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("AGENTS.md"), "Synthetic project").unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_mc"))
            .current_dir(&project)
            .arg("--home")
            .arg(&home)
            .arg("review")
            .args(args)
            .output()
            .unwrap()
    };
    assert_eq!(run(&[]).status.code(), Some(1));
    assert!(!home.exists());
    let linked = project.join("private-name.txt");
    fs::write(&linked, "Synthetic v1").unwrap();
    mc(
        &home,
        &project,
        &[
            "save",
            "-s",
            "First label",
            "-m",
            "First summary",
            "--source-file",
            "private-name.txt",
        ],
    );
    mc(
        &home,
        &project,
        &["save", "-s", "Second label", "-m", "Second summary"],
    );
    let other = fixture.join("other-project");
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("AGENTS.md"), "Other project").unwrap();
    mc(
        &home,
        &other,
        &["save", "-s", "Another label", "-m", "Another summary"],
    );
    let before = fs::read(home.join("config.toml")).unwrap();
    let initial = run(&["--json", "--check"]);
    assert!(
        initial.status.success(),
        "{}",
        String::from_utf8_lossy(&initial.stderr)
    );
    let report: Value = serde_json::from_slice(&initial.stdout).unwrap();
    assert_eq!(report["checked"], 2);
    assert_eq!(report["current"], 1);
    assert_eq!(report["unlinked"], 1);
    assert_eq!(report["schema_version"], 1);
    assert!(run(&["--summary", "--check"]).status.success());
    for args in [
        vec!["--summary", "--html"],
        vec!["--summary", "--limit", "1"],
        vec!["--summary", "--after", "00000000000000000000000000000000"],
        vec!["--require-links"],
    ] {
        let rejected = run(&args);
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty());
    }
    for args in [
        vec!["--check", "--require-links"],
        vec!["--summary", "--check", "--require-links"],
    ] {
        assert_eq!(run(&args).status.code(), Some(2));
    }
    let first = run(&["--json", "--check", "--limit", "1"]);
    assert_eq!(first.status.code(), Some(2));
    let page: Value = serde_json::from_slice(&first.stdout).unwrap();
    let cursor = page["next_after"].as_str().unwrap();
    let second = run(&["--json", "--check", "--limit", "1", "--after", cursor]);
    assert!(second.status.success());
    let last: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(last["checked"], 1);
    assert!(last["next_after"].is_null());
    assert_ne!(page["current"], last["current"]);
    assert!(!run(&["--after", "invalid"]).status.success());
    assert!(!run(&["--limit", "1001"]).status.success());
    fs::write(&linked, "Synthetic v2").unwrap();
    let stale = run(&["--json", "--check"]);
    assert_eq!(stale.status.code(), Some(2));
    let json = String::from_utf8(stale.stdout).unwrap();
    let report: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        report["findings"][0]["states"],
        serde_json::json!(["changed"])
    );
    let id = report["findings"][0]["memory_id"].as_str().unwrap();
    let totals = run(&["--summary", "--check", "--json"]);
    assert_eq!(totals.status.code(), Some(2));
    let counts: Value = serde_json::from_slice(&totals.stdout).unwrap();
    assert_eq!(counts["checked"], 2);
    assert_eq!(counts["needs_review"], 1);
    assert_eq!(counts["unlinked"], 1);
    assert_eq!(counts["current"], 0);
    assert_eq!(counts.as_object().unwrap().len(), 6);
    assert!(!counts.to_string().contains(id));
    let text = mc(&home, &project, &["review"]);
    assert!(text.contains(&format!("mc inspect M:{id}")));
    let html = mc(&home, &project, &["review", "--html"]);
    assert!(html.contains(&format!("mc inspect M:{id}")));
    assert!(html.contains("File changed"));
    assert!(html.contains("default-src 'none'"));
    assert!(!html.contains("<script"));
    assert!(!run(&["--html", "--json"]).status.success());
    for forbidden in [
        "private-name",
        "sample-app",
        "label",
        "summary",
        "Synthetic",
    ] {
        assert!(!text.contains(forbidden) && !json.contains(forbidden));
    }
    for forbidden in [
        "private-name",
        "sample-app",
        "First label",
        "First summary",
        "Synthetic",
    ] {
        assert!(!html.contains(forbidden));
    }
    assert_eq!(before, fs::read(home.join("config.toml")).unwrap());
    mc(&home, &project, &["forget", id]);
    assert!(run(&["--check"]).status.success());
    mc(&home, &project, &["init", "--pointer-only"]);
    let denied = run(&["--html"]);
    assert_eq!(denied.status.code(), Some(1));
    assert!(denied.stdout.is_empty());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("pointer-only"));
    assert!(run(&["--summary", "--json", "--check"]).status.success());
    assert!(run(&["--check"]).status.success());
    fs::remove_dir_all(fixture).unwrap();
}

#[test]
fn stdio_rejects_bad_frames_without_mutating_or_losing_sync() {
    let fixture = env::temp_dir().join(format!("mc-stdio-{}", uuid::Uuid::new_v4()));
    let home = fixture.join("store");
    let project = fixture.join("sample-app");
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("AGENTS.md"), "Synthetic project").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_mc"))
        .current_dir(&project)
        .arg("--home")
        .arg(&home)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        input.write_all(b"\n\xff\n").unwrap();
        input.write_all(&vec![b' '; 2 * 1024 * 1024]).unwrap();
        input.write_all(b"\nnull\n").unwrap();
        for request in [
            serde_json::json!({"jsonrpc":"2.0","method":"initialize","id":"init","params":{"protocolVersion":"unsupported","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            serde_json::json!({"jsonrpc":"2.0","method":"tools/list","id":"list"}),
            serde_json::json!({"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"other","arguments":{"a":"save","s":"wrong","m":"ignored"}}}),
            serde_json::json!({"jsonrpc":"2.0","method":"tools/call","id":2,"params":{"name":"mc","arguments":{"a":"save","prefs":"false","s":"wrong","m":"ignored"}}}),
            serde_json::json!({"jsonrpc":"2.0","method":"tools/call","id":3,"params":{"name":"mc","arguments":{"a":"save","p":".","prefs":true,"s":"wrong","m":"ignored"}}}),
            serde_json::json!({"jsonrpc":"2.0","method":"tools/call","id":4,"params":{"name":"mc","arguments":{"a":"status"}}}),
        ] {
            writeln!(input, "{request}").unwrap();
        }
        for sequence in 0..10_000 {
            writeln!(
                input,
                r#"{{"jsonrpc":"2.0","method":"ping","id":{sequence}}}"#
            )
            .unwrap();
        }
    });
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(output.status.success());
    let replies = String::from_utf8(output.stdout).unwrap();
    let mut rows = replies
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap());
    for code in [-32700, -32700, -32600] {
        assert_eq!(rows.next().unwrap()["error"]["code"], code);
    }
    let handshake = rows.next().unwrap();
    assert_eq!(handshake["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(
        handshake["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(rows.next().unwrap()["result"]["tools"][0]["name"], "mc");
    for _ in 0..3 {
        let code = -32602;
        assert_eq!(rows.next().unwrap()["error"]["code"], code);
    }
    let status = rows.next().unwrap();
    assert_eq!(status["id"], 4);
    assert!(
        status["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("curated=0")
    );
    for sequence in 0..10_000 {
        let reply = rows.next().unwrap();
        assert_eq!(reply["id"], sequence);
        assert_eq!(reply["result"], serde_json::json!({}));
    }
    assert!(rows.next().is_none());
    assert!(!home.join("vaults/user_preferences").exists());
    fs::remove_dir_all(fixture).unwrap();
}

#[test]
fn aggregate_metrics_and_batched_version_search_do_not_export_content() {
    let fixture = env::temp_dir().join(format!("mc-metrics-{}", uuid::Uuid::new_v4()));
    let home = fixture.join("store");
    let project = fixture.join("sample-app");
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("AGENTS.md"), "Synthetic project").unwrap();
    mc(
        &home,
        &project,
        &[
            "save",
            "-s",
            "Version 3.1.0",
            "-m",
            "Bluebird changes documentation",
        ],
    );
    let packet = mc(
        &home,
        &project,
        &["recall", "Tool 3.1.0", "--also", "Tool 3.2.0"],
    );
    assert_eq!(packet.matches("Bluebird").count(), 1);
    assert!(packet.contains("(no matches)"));
    let report = mc(&home, &project, &["metrics"]);
    for private in ["Bluebird", "Tool", "sample-app", "Version 3.1.0"] {
        assert!(!report.contains(private));
    }
    let summary: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(summary["retrieval_daily"][0]["calls"], 2);
    assert_eq!(summary["retrieval_daily"][0]["empty"], 1);
    assert_eq!(summary["sources"]["unlinked"], 1);
}

#[test]
fn reviewed_decision_round_trips_through_cli() {
    let fixture = env::temp_dir().join(format!("mc-cli-{}", uuid::Uuid::new_v4()));
    let home = fixture.join("store");
    let project = fixture.join("sample-app");
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("AGENTS.md"), "Synthetic project").unwrap();
    let source = project.join("release.txt");
    fs::write(&source, "Package the sample as a ZIP.").unwrap();
    mc(
        &home,
        &project,
        &[
            "save",
            "-s",
            "Package choice",
            "-m",
            "Use ZIP.",
            "-k",
            "packaging",
            "--kind",
            "decision",
            "--source-file",
            "release.txt",
        ],
    );
    let listed = mc(&home, &project, &["list"]);
    let original_id = listed
        .split_whitespace()
        .next()
        .unwrap()
        .trim_start_matches("M:");
    let inspected: Value =
        serde_json::from_str(&mc(&home, &project, &["inspect", original_id, "--json"])).unwrap();
    assert_eq!(
        inspected["evidence"][0]["current_status"],
        "verified_unchanged"
    );
    assert!(inspected["evidence"][0]["content_preview"].is_null());
    let compiled = fs::read_dir(home.join("briefs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let content = fs::read_to_string(compiled.path()).unwrap();
    assert!(content.contains(&format!("mc inspect M:{original_id}")));
    assert!(!content.contains("Package choice"));
    assert!(!content.contains("Use ZIP."));
    assert!(mc(&home, &project, &["brief"]).contains("Use ZIP."));
    fs::write(&source, "Package the sample as a TAR.").unwrap();
    let stale_brief = mc(&home, &project, &["brief"]);
    assert!(stale_brief.contains("Memory requires source review"));
    assert!(!stale_brief.contains("Use ZIP."));
    assert!(!stale_brief.contains("Package choice"));
    for args in [&["list"][..], &["browse", "--topic", "packaging"]] {
        let view = mc(&home, &project, args);
        assert!(view.contains("Memory requires source review"));
        assert!(!view.contains("Package choice"));
        assert!(!view.contains("Use ZIP."));
    }
    let changed: Value =
        serde_json::from_str(&mc(&home, &project, &["inspect", original_id, "--json"])).unwrap();
    assert_eq!(changed["evidence"][0]["current_status"], "changed");
    let stale_recall = mc(&home, &project, &["recall", "packaging", "--curated-only"]);
    assert!(stale_recall.contains("Linked source evidence is stale or unavailable"));
    assert!(!stale_recall.contains("Package choice"));
    assert!(!stale_recall.contains("Use ZIP."));
    let stale_explain = mc(
        &home,
        &project,
        &["recall", "packaging", "--curated-only", "--explain"],
    );
    assert!(stale_explain.contains("changed"));
    assert!(!stale_explain.contains("Use ZIP."));
    fs::remove_file(&source).unwrap();
    let missing_recall = mc(&home, &project, &["recall", "packaging", "--curated-only"]);
    assert!(missing_recall.contains("unavailable_or_outside_project"));
    assert!(!missing_recall.contains("Package choice"));
    fs::write(&source, "Package the sample as a TAR.").unwrap();
    mc(
        &home,
        &project,
        &[
            "save",
            "-s",
            "Current package choice",
            "-m",
            "Use TAR.",
            "-k",
            "packaging",
            "--kind",
            "decision",
            "--source-file",
            "release.txt",
            "--supersedes",
            &original_id[..8],
        ],
    );
    let topics = mc(&home, &project, &["browse"]);
    assert!(topics.contains("packaging"));
    let choices = mc(
        &home,
        &project,
        &["browse", "--topic", "packaging", "--kind", "decision"],
    );
    assert!(choices.contains("Current package choice"));
    assert!(!choices.contains(original_id));
    assert!(choices.contains("[decision active] ["));
    let recall = mc(
        &home,
        &project,
        &["recall", "packaging", "--explain", "--curated-only"],
    );
    assert!(recall.contains("Current package choice"));
    assert!(recall.contains("lexical rank"));
    assert!(!recall.contains("Use ZIP."));
    let new_id = mc(&home, &project, &["list"]);
    let new_id = new_id
        .split_whitespace()
        .next()
        .unwrap()
        .trim_start_matches("M:");
    let current: Value = serde_json::from_str(&mc(
        &home,
        &project,
        &["inspect", new_id, "--json", "--show-source"],
    ))
    .unwrap();
    assert_eq!(
        current["evidence"][0]["content_preview"],
        "Package the sample as a TAR."
    );
    assert_eq!(current["relations"][0]["related_memory_id"], original_id);
    mc(
        &home,
        &project,
        &[
            "ingest",
            "--client",
            "codex",
            "--chat",
            "synthetic-chat",
            "--role",
            "user",
            "--text",
            "Synthetic captured turn for inspect lookup.",
        ],
    );
    let captured_list = mc(&home, &project, &["browse", "--kind", "captured"]);
    let captured_id = captured_list
        .split_whitespace()
        .find(|part| part.starts_with("C:"))
        .expect("captured browse ID")
        .to_owned();
    let captured_inspect: Value =
        serde_json::from_str(&mc(&home, &project, &["inspect", &captured_id, "--json"])).unwrap();
    assert_eq!(
        captured_inspect["event_id"],
        captured_id.trim_start_matches("C:")
    );
    assert!(
        captured_inspect["text"]
            .as_str()
            .unwrap()
            .contains("Synthetic captured turn")
    );
    mc(&home, &project, &["forget", new_id]);
    assert!(!mc(&home, &project, &["browse", "--topic", "packaging"]).contains(new_id));
    mc(&home, &project, &["unforget", new_id]);
    assert!(mc(&home, &project, &["list"]).contains(new_id));
    fs::remove_dir_all(fixture).unwrap();
}

#[test]
fn save_without_evidence_uses_normal_cli_path() {
    let fixture = env::temp_dir().join(format!("mc-cli-{}", uuid::Uuid::new_v4()));
    let home = fixture.join("store");
    let project = fixture.join("sample-app");
    fs::create_dir_all(&project).unwrap();
    let saved = mc(
        &home,
        &project,
        &[
            "save",
            "-s",
            "Synthetic choice",
            "-m",
            "Use the local fallback.",
        ],
    );
    assert!(saved.contains("saved M:"));
    fs::remove_dir_all(fixture).unwrap();
}

#[test]
fn wrong_passphrase_restore_leaves_destination_untouched() {
    let fixture = env::temp_dir().join(format!("mc-restore-cli-{}", uuid::Uuid::new_v4()));
    let source_home = fixture.join("source-home");
    let target_home = fixture.join("target-home");
    let project = fixture.join("sample-app");
    let archive = fixture.join("synthetic.mcpack");
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(&target_home).unwrap();
    fs::write(target_home.join("keep.txt"), b"pre-existing synthetic data").unwrap();

    let backup = Command::new(env!("CARGO_BIN_EXE_mc"))
        .current_dir(&project)
        .arg("--home")
        .arg(&source_home)
        .args([
            "backup",
            "--out",
            archive.to_str().unwrap(),
            "--vaults-only",
            "--passphrase",
            "synthetic-correct-passphrase",
        ])
        .output()
        .expect("create a synthetic encrypted archive");
    assert!(
        backup.status.success(),
        "{}",
        String::from_utf8_lossy(&backup.stderr)
    );

    let restore = Command::new(env!("CARGO_BIN_EXE_mc"))
        .current_dir(&project)
        .arg("--home")
        .arg(&target_home)
        .args([
            "restore",
            archive.to_str().unwrap(),
            "--passphrase",
            "synthetic-wrong-passphrase",
            "--apply",
            "--vaults-only",
        ])
        .output()
        .expect("invoke restore with a wrong passphrase");
    assert!(!restore.status.success());
    assert_eq!(
        fs::read(target_home.join("keep.txt")).unwrap(),
        b"pre-existing synthetic data"
    );
    assert!(!target_home.join("config.toml").exists());
    fs::remove_dir_all(fixture).unwrap();
}

#[test]
fn cli_entrypoint_commands_smoke() {
    let fixture = env::temp_dir().join(format!("mc-cli-{}", uuid::Uuid::new_v4()));
    let project = fixture.join("sample-app");
    fs::create_dir_all(&project).unwrap();
    for args in [
        vec!["--version"],
        vec!["--home", fixture.to_str().unwrap(), "status", "--json"],
        vec![
            "--home",
            fixture.to_str().unwrap(),
            "list",
            "--project",
            project.to_str().unwrap(),
        ],
        vec![
            "--home",
            fixture.to_str().unwrap(),
            "brief",
            "--project",
            project.to_str().unwrap(),
        ],
        vec![
            "--home",
            fixture.to_str().unwrap(),
            "init",
            project.to_str().unwrap(),
        ],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_mc"))
            .args(&args)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    fs::remove_dir_all(fixture).unwrap();
}

#[test]
fn chats_and_offset_pagination_work_without_exposing_payloads() {
    let fixture = env::temp_dir().join(format!("mc-chats-{}", uuid::Uuid::new_v4()));
    let home = fixture.join("home");
    let project = fixture.join("proj");
    fs::create_dir_all(&project).unwrap();
    mc(&home, &project, &["init", "--apply"]);
    mc(
        &home,
        &project,
        &[
            "save",
            "-s",
            "Alpha choice",
            "-m",
            "Synthetic alpha summary.",
            "-k",
            "alpha",
        ],
    );
    mc(
        &home,
        &project,
        &[
            "save",
            "-s",
            "Beta choice",
            "-m",
            "Synthetic beta summary.",
            "-k",
            "beta",
        ],
    );
    let list_p0 = mc(&home, &project, &["list", "--limit", "1", "--offset", "0"]);
    let list_p1 = mc(&home, &project, &["list", "--limit", "1", "--offset", "1"]);
    assert_ne!(list_p0, list_p1);
    assert!(list_p0.contains("M:") && list_p1.contains("M:"));

    let topic_p0 = mc(
        &home,
        &project,
        &["browse", "--limit", "1", "--offset", "0"],
    );
    let topic_p1 = mc(
        &home,
        &project,
        &["browse", "--limit", "1", "--offset", "1"],
    );
    assert!(topic_p0.contains("alpha") && topic_p1.contains("beta"));

    mc(
        &home,
        &project,
        &[
            "ingest",
            "--client",
            "codex",
            "--chat",
            "chat-alpha",
            "--role",
            "user",
            "--text",
            "Secretive synthetic payload alpha",
        ],
    );
    mc(
        &home,
        &project,
        &[
            "ingest",
            "--client",
            "claude",
            "--chat",
            "chat-beta",
            "--role",
            "user",
            "--text",
            "Secretive synthetic payload beta",
        ],
    );
    let cap_p0 = mc(
        &home,
        &project,
        &[
            "browse", "--kind", "captured", "--limit", "1", "--offset", "0",
        ],
    );
    let cap_p1 = mc(
        &home,
        &project,
        &[
            "browse", "--kind", "captured", "--limit", "1", "--offset", "1",
        ],
    );
    assert_ne!(cap_p0, cap_p1);

    let chats_json = mc(&home, &project, &["chats", "--json"]);
    assert!(!chats_json.contains("Secretive synthetic payload"));
    let chats: Vec<Value> = serde_json::from_str(&chats_json).unwrap();
    assert_eq!(chats.len(), 2);

    mc(
        &home,
        &project,
        &[
            "chat-policy",
            "--client",
            "codex",
            "--chat",
            "chat-alpha",
            "--exclude",
        ],
    );
    let filtered: Vec<Value> = serde_json::from_str(&mc(
        &home,
        &project,
        &["chats", "--client", "codex", "--json"],
    ))
    .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0]["chat_id"], "chat-alpha");
    assert_eq!(filtered[0]["excluded"], true);

    fs::remove_dir_all(fixture).unwrap();
}
