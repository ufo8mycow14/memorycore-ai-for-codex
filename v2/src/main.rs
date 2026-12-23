use clap::{Parser, Subcommand};
use memorycore::adapters::{
    detect_adapters, render_global_pointer, sync_all_project_instructions, sync_global_adapters,
    sync_project_instruction,
};
use memorycore::brief::{
    BriefSource, brief_memories, compile_all_briefs, compile_project_brief,
    compile_user_prefs_brief,
};
use memorycore::capture::run_capture_and_consolidation;
use memorycore::crypto::{atomic_write, sha256_str};
use memorycore::evidence::{EvidenceDraft, MemoryWrite};
use memorycore::format::{estimate_tokens, format_brief_text, format_proposals_text};
use memorycore::home::{BriefMode, Home};
use memorycore::mcp::{serve_stdio, slim_tool_schema};
use memorycore::migrate::{
    RestoreOptions, export_pack, export_pack_full, import_pack, restore_pack,
};
use memorycore::review::{MAX_PAGE_SIZE, PAGE_SIZE, Review};
use memorycore::semantic::SemanticEngine;
use memorycore::upgrade_v1::import_from_v1;
use memorycore::vault::Vault;
use memorycore::workstation::scan_workstation;
use memorycore::{DEFAULT_BRIEF_TOKENS, DEFAULT_RECALL_TOKENS, McResult, PROFILE_NAME, VERSION};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "mc",
    version = VERSION,
    about = "MemoryCore | Encrypted project memory on this Windows account",
    after_help = "Start with: mc brief  ·  mc recall QUERY  ·  mc review\nCheck a source: mc inspect M:ID\nUse mc COMMAND --help for options. Workstation migration is explicit only."
)]
struct Cli {
    /// Override central MemoryCore home directory (default: C:\MemoryCore or MEMORYCORE_HOME)
    #[arg(long, global = true)]
    home: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(clap::Args)]
struct ReviewArgs {
    #[arg(short, long)]
    project: Option<PathBuf>,
    #[arg(
        long,
        conflicts_with = "html",
        help = "Emit versioned JSON instead of a terminal summary"
    )]
    json: bool,
    #[arg(
        long,
        help = "Print a self-contained offline report for a non-sensitive project"
    )]
    html: bool,
    #[arg(long, help = "Exit 2 for source issues or a remaining page")]
    check: bool,
    #[arg(long, conflicts_with_all = ["html", "after", "limit"], help = "Check the whole project and return totals without record IDs")]
    summary: bool,
    #[arg(
        long,
        requires = "check",
        help = "Also exit 2 for memories without a source"
    )]
    require_links: bool,
    #[arg(long, help = "Continue after the previous page's next_after ID")]
    after: Option<String>,
    #[arg(short, long, default_value_t = PAGE_SIZE, value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_PAGE_SIZE)))]
    limit: u32,
}

impl ReviewArgs {
    fn execute(self, home: &Home) -> McResult<std::process::ExitCode> {
        use std::io::Write;
        let project = match self.project {
            Some(path) => path,
            None => std::env::current_dir()?,
        };
        let (output, attention, unlinked) = if self.summary {
            let report = memorycore::review::ReviewSummary::scan(home, &project)?;
            let output = if self.json {
                serde_json::to_string_pretty(&report)?
            } else {
                report.text()
            };
            (output, report.needs_review != 0, report.unlinked)
        } else {
            let report = Review::scan(home, &project, self.after.as_deref(), self.limit)?;
            let output = if self.json {
                serde_json::to_string_pretty(&report)?
            } else if self.html {
                report.html()?
            } else {
                report.text()
            };
            (output, report.needs_attention(), report.unlinked)
        };
        writeln!(std::io::stdout().lock(), "{}", output.trim_end())?;
        Ok(
            if self.check && (attention || (self.require_links && unlinked != 0)) {
                std::process::ExitCode::from(2)
            } else {
                std::process::ExitCode::SUCCESS
            },
        )
    }
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Check a user prompt before answering, or resume a project-bound handoff")]
    Rollover(memorycore::rollover::Args),
    /// Print a compact project brief within an estimated token budget
    Brief {
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(long)]
        prefs: bool,
        #[arg(short, long, default_value_t = DEFAULT_BRIEF_TOKENS)]
        tokens: usize,
        #[arg(long)]
        no_chats: bool,
    },
    /// Hybrid TurboVec + FTS5 recall returning ultra-terse plain text
    Recall {
        query: String,
        #[arg(long, help = "Additional searches in the same engine, up to seven")]
        also: Vec<String>,
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(long)]
        prefs: bool,
        #[arg(
            short,
            long,
            help = "Estimated output budget per search; adaptive if omitted"
        )]
        tokens: Option<usize>,
        #[arg(short, long, default_value_t = 8)]
        limit: usize,
        #[arg(long)]
        curated_only: bool,
        /// Show matching signals for returned records
        #[arg(long)]
        explain: bool,
    },
    /// Save a credential-screened curated memory and refresh the compiled brief (if non-sensitive)
    Save {
        #[arg(short, long)]
        subject: String,
        #[arg(short = 'm', long)]
        summary: String,
        #[arg(short, long, default_value = "")]
        keywords: String,
        #[arg(long, default_value = "semantic")]
        kind: String,
        #[arg(long)]
        pin: bool,
        /// Bind to a file inside this project. Store its locator and hash.
        #[arg(long, conflicts_with_all = ["source_event", "prefs"])]
        source_file: Option<String>,
        /// Require the file to match this SHA-256 when saving
        #[arg(long, requires = "source_file")]
        source_sha256: Option<String>,
        /// Bind to an existing visible event in this project's vault
        #[arg(long, conflicts_with = "prefs")]
        source_event: Option<String>,
        /// Replace an active project memory and keep its correction history
        #[arg(long, conflicts_with = "prefs")]
        supersedes: Option<String>,
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(long)]
        prefs: bool,
    },
    /// Inspect a project memory, its source and its correction history
    Inspect {
        id: String,
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        /// Include a bounded source excerpt when its evidence is available
        #[arg(long)]
        show_source: bool,
    },
    #[command(about = "Check linked sources without printing memory text or changing the vault")]
    Review(ReviewArgs),
    #[command(about = "Read aggregate retrieval, proposal and source-health counters as JSON")]
    Metrics {
        #[arg(short, long)]
        project: Option<PathBuf>,
    },
    /// Browse project topics and reviewed memories
    Browse {
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(long)]
        topic: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(short, long, default_value_t = 12)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = DEFAULT_RECALL_TOKENS)]
        tokens: usize,
    },
    /// List captured chat metadata (no message text) for chat-policy discovery
    Chats {
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(long)]
        client: Option<String>,
        #[arg(short, long, default_value_t = 25)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long)]
        json: bool,
    },
    /// View or change capture and recall eligibility for one project's chat
    ChatPolicy {
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(long)]
        client: String,
        #[arg(long)]
        chat: String,
        #[arg(long, conflicts_with = "include")]
        exclude: bool,
        #[arg(long)]
        include: bool,
    },
    /// List active curated memories
    List {
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(long)]
        prefs: bool,
        #[arg(short, long, default_value_t = 15)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// Recoverably forget a curated memory by ID
    Forget {
        memory_id: String,
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(long)]
        prefs: bool,
    },
    /// Restore a previously forgotten curated memory by ID (alias: recover)
    #[command(alias = "recover")]
    Unforget {
        memory_id: String,
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(long)]
        prefs: bool,
    },
    /// Read a visible captured event by its full ID or unique prefix
    History {
        event_id: String,
        #[arg(short, long)]
        project: Option<PathBuf>,
    },
    /// List 24-hour idle consolidation proposals awaiting review
    Proposals {
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(long, default_value = "pending")]
        status: String,
    },
    /// Approve a consolidation proposal into curated memory (requires cryptographic review_digest)
    Accept {
        proposal_id: String,
        review_digest: String,
        #[arg(long)]
        pin: bool,
        #[arg(short, long)]
        project: Option<PathBuf>,
    },
    /// Reject a consolidation proposal permanently so it will not be resurrected
    Reject {
        proposal_id: String,
        review_digest: String,
        #[arg(short, long)]
        project: Option<PathBuf>,
    },
    /// Universal CLI ingestion hook for any physical, custom, or headless AI agent
    Ingest {
        #[arg(long)]
        client: String,
        #[arg(long)]
        chat: String,
        #[arg(long)]
        role: String,
        #[arg(long)]
        text: String,
        #[arg(long)]
        external: bool,
        #[arg(short, long)]
        project: Option<PathBuf>,
    },
    #[command(flatten)]
    Workstation(WorkstationCommand),
}

#[derive(Subcommand)]
enum WorkstationCommand {
    #[command(about = "Show encryption, storage, daemon and adapter status")]
    Status {
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run the single low-RAM background capture + 24h consolidation + brief compiler daemon
    Daemon {
        #[arg(long)]
        once: bool,
        #[arg(long, default_value_t = 15)]
        interval: u64,
        #[arg(long, default_value_t = 25)]
        max_files: usize,
    },
    /// Run the optional project-bound stdio MCP server for GUI clients
    Mcp {
        #[arg(short, long)]
        project: Option<PathBuf>,
    },
    /// List all supported AI programs detected on this device and their markdown entry points
    Adapters,
    /// Register a project, classify privacy mode, compile its brief, and optionally sync its AGENTS.md pointer
    Init {
        path: Option<PathBuf>,
        #[arg(long)]
        pointer_only: bool,
        #[arg(long)]
        compiled: bool,
        #[arg(long)]
        apply: bool,
    },
    /// Compile briefs and sync fenced MemoryCore pointer blocks across detected AI markdown files (dry-run unless --apply)
    Sync {
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        projects: bool,
        #[arg(long)]
        include_undetected: bool,
        #[arg(long)]
        only: Option<String>,
    },
    /// One-command central hub setup on this device (hardens C:\MemoryCore, compiles briefs, syncs AI markdown adapters)
    Setup {
        #[arg(long)]
        auto: bool,
        #[arg(long)]
        apply: bool,
    },
    /// Inspect everything MemoryCore has learned about this workstation (AI programs, markdown, skills, MCPs, plugins, projects)
    Inventory {
        #[arg(long)]
        json: bool,
    },
    /// Full workstation migration backup: encrypted vaults + markdown rules + skills + credential-scrubbed MCP/plugins/harnesses + project map
    Backup {
        #[arg(short, long)]
        out: PathBuf,
        #[arg(long, default_value = "MEMORYCORE_MIGRATION_PASS")]
        passphrase_env: String,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        include_models: bool,
        /// Backup encrypted vaults and config only (omit AI workstation skills/MCP/markdown bundle)
        #[arg(long)]
        vaults_only: bool,
    },
    /// Single-command migration restore/reinstall on a new device (alias: reinstall). Dry-run unless --apply
    #[command(alias = "reinstall")]
    Restore {
        archive: PathBuf,
        #[arg(long, default_value = "MEMORYCORE_MIGRATION_PASS")]
        passphrase_env: String,
        #[arg(long)]
        passphrase: Option<String>,
        /// Path remap(s) in OLD=NEW format (repeatable), e.g. --remap "C:\Projects=D:\Work"
        #[arg(long = "remap")]
        remaps: Vec<String>,
        /// Actually write restored vaults, markdown rules, skills, and configs (omit for safe dry-run preview)
        #[arg(long)]
        apply: bool,
        /// Recreate missing project root directories under the workspace
        #[arg(long)]
        recreate_project_dirs: bool,
        /// Restore encrypted vaults only without unpacking workstation markdown/skills/MCP configs
        #[arg(long)]
        vaults_only: bool,
        /// Optional override for user home directory (for sandboxed restore testing)
        #[arg(long)]
        user_home: Option<PathBuf>,
    },
    /// Export encrypted vaults & config into one Argon2id/AES-256-GCM portable .mcpack archive
    Export {
        #[arg(short, long)]
        out: PathBuf,
        #[arg(long, default_value = "MEMORYCORE_MIGRATION_PASS")]
        passphrase_env: String,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        include_models: bool,
    },
    /// Import a portable .mcpack archive into this device's central hub, re-binding keys & remapping paths
    Import {
        archive: PathBuf,
        #[arg(long, default_value = "MEMORYCORE_MIGRATION_PASS")]
        passphrase_env: String,
        #[arg(long)]
        passphrase: Option<String>,
        /// Path remap(s) in OLD=NEW format (repeatable), e.g. --remap "C:\Old=D:\New"
        #[arg(long = "remap")]
        remaps: Vec<String>,
    },
    /// Safely import curated memories & preferences from v1.x (.memorycore) read-only into the central hub
    UpgradeV1 {
        #[arg(long)]
        from: PathBuf,
    },
    /// Estimate the sizes of the optional MCP schema and Markdown pointer
    BenchTokens,
}

fn main() -> std::process::ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("mc error: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[inline(never)]
fn run(cli: Cli) -> McResult<std::process::ExitCode> {
    let home_root = Home::resolve(cli.home);
    // Restore authenticates the archive before initialising the destination.
    let home = if matches!(
        &cli.cmd,
        Command::Workstation(
            WorkstationCommand::Restore { .. } | WorkstationCommand::Import { .. }
        ) | Command::Review(_)
            | Command::Metrics { .. }
            | Command::Rollover(_)
    ) {
        Home { root: home_root }
    } else {
        Home::open(home_root)?
    };

    match cli.cmd {
        Command::Rollover(args) => args.execute(&home)?,
        Command::Brief {
            project,
            prefs,
            tokens,
            no_chats,
        } => {
            let started = std::time::Instant::now();
            let (vault, name, root) = open_bound_vault(&home, project, prefs)?;
            let source = root
                .as_deref()
                .map_or(BriefSource::Preferences, BriefSource::Project);
            let (pinned, recent) = brief_memories(&vault, source)?;
            let chats = if prefs || no_chats {
                Vec::new()
            } else {
                vault.recent_captured(4, 150)?
            };
            let st = vault.stats()?;
            let output = format_brief_text(
                &name,
                &pinned,
                &recent,
                &chats,
                st.pending_proposals.max(0) as usize,
                tokens,
            );
            vault.observe_retrieval("cli_brief", "", &output, started);
            print!("{output}");
        }
        Command::Recall {
            query,
            also,
            project,
            prefs,
            tokens,
            limit,
            curated_only,
            explain,
        } => {
            if also.len() > 7
                || std::iter::once(&query)
                    .chain(&also)
                    .any(|value| value.trim().is_empty())
            {
                return Err("provide one to eight non-empty queries".into());
            }
            let (vault, _, project_root) = open_bound_vault(&home, project, prefs)?;
            let mut engine = SemanticEngine::new(home.models_dir(), home.bin_dir());
            for (index, query) in std::iter::once(query).chain(also).enumerate() {
                if index > 0 {
                    println!();
                }
                let started = std::time::Instant::now();
                let cap = if prefs || curated_only {
                    Vec::new()
                } else {
                    vault.search_captured(&query, limit.min(6), 220)?
                };
                if explain {
                    use std::fmt::Write as _;
                    let (mut cur, mode, trace) =
                        vault.recall_curated_with_trace(&query, limit, Some(&mut engine))?;
                    let source_statuses = if let Some(root) = &project_root {
                        vault.guard_recall_sources(&mut cur, root)?
                    } else {
                        std::collections::HashMap::new()
                    };
                    let mut output = format!("Recall mode: {mode}\n");
                    for memory in &cur {
                        if let Some(hit) = trace.get(&memory.memory_id) {
                            write!(output, "M:{} {}", memory.memory_id, memory.subject)?;
                            if let Some(rank) = hit.lexical_rank {
                                write!(output, " | lexical rank {rank}")?;
                            }
                            if let Some(rank) = hit.semantic_rank {
                                write!(output, " | semantic rank {rank}")?;
                            }
                            if let Some(status) = source_statuses.get(&memory.memory_id) {
                                write!(output, " | {status}")?;
                                writeln!(output, "\n  {}", memory.summary)?;
                            } else if project_root.is_some() {
                                writeln!(output, " | no linked source\n  {}", memory.summary)?;
                            } else {
                                writeln!(output, "\n  {}", memory.summary)?;
                            }
                        }
                    }
                    for event in &cap {
                        writeln!(
                            output,
                            "C:{} | captured text match | {}: {}",
                            event.event_id, event.role, event.text
                        )?;
                    }
                    if cur.is_empty() && cap.is_empty() {
                        output.push_str("(no matches)\n");
                    }
                    let output = memorycore::format::fit_token_budget(
                        &output,
                        tokens.unwrap_or(DEFAULT_RECALL_TOKENS),
                    );
                    vault.observe_retrieval("cli_recall", &mode, &output, started);
                    print!("{output}");
                } else {
                    let (mut cur, mode) = vault.recall_curated(&query, limit, Some(&mut engine))?;
                    if let Some(root) = &project_root {
                        vault.guard_recall_sources(&mut cur, root)?;
                    }
                    let output =
                        memorycore::format::recall_packet(&query, &mode, &cur, &cap, tokens);
                    vault.observe_retrieval("cli_recall", &mode, &output, started);
                    print!("{output}");
                }
            }
        }
        Command::Save {
            subject,
            summary,
            keywords,
            kind,
            pin,
            source_file,
            source_sha256,
            source_event,
            supersedes,
            project,
            prefs,
        } => {
            let mut cfg = home.load_config()?;
            let mut engine = SemanticEngine::new(home.models_dir(), home.bin_dir());
            if prefs {
                let (d, s) = home.prefs_vault_dir();
                let vault = Vault::open(d, s)?;
                let rec = vault.save_memory(
                    &kind,
                    &subject,
                    &summary,
                    &keywords,
                    pin,
                    "curated",
                    Some(&mut engine),
                    cfg.max_rolling_backups,
                )?;
                compile_user_prefs_brief(&home).map_err(|e| {
                    format!("preference saved, but its brief could not be refreshed: {e}")
                })?;
                println!("saved prefs M:{} — {}", &rec.memory_id[..8], rec.subject);
            } else {
                let raw_p = project
                    .or_else(|| std::env::current_dir().ok())
                    .ok_or("project path required")?;
                let root = home.resolve_project_root(&raw_p, &cfg)?;
                let entry = home.ensure_project_registered(&mut cfg, &root, None)?;
                let (d, s) = home.vault_dir_for_entry(&entry);
                let vault = Vault::open(d, s)?;
                let evidence = source_file
                    .map(|relative_path| EvidenceDraft::LocalFile {
                        relative_path,
                        expected_sha256: source_sha256,
                    })
                    .or_else(|| {
                        source_event.map(|event_id| EvidenceDraft::CapturedEvent { event_id })
                    });
                let write = MemoryWrite {
                    kind,
                    subject,
                    summary,
                    keywords,
                    pinned: pin,
                    source: "curated".into(),
                    evidence,
                    supersedes,
                };
                let rec = vault.save_with_evidence(
                    &write,
                    Some(&mut engine),
                    cfg.max_rolling_backups,
                    &root,
                )?;
                let brief = compile_project_brief(&home, &cfg, &entry).map_err(|e| {
                    format!(
                        "memory {} saved, but its brief could not be refreshed: {e}",
                        rec.memory_id
                    )
                })?;
                println!(
                    "saved M:{} ({}) | brief={:?} ({} tok)",
                    &rec.memory_id[..8],
                    rec.subject,
                    brief.mode,
                    brief.tokens
                );
            }
            engine.unload();
        }
        Command::List {
            project,
            prefs,
            limit,
            offset,
        } => {
            let (vault, name, root) = open_bound_vault(&home, project, prefs)?;
            let mut rows = vault.list_memories(limit, offset)?;
            if let Some(root) = &root {
                vault.guard_recall_sources(&mut rows, root)?;
            }
            if rows.is_empty() {
                println!("({name}: no active curated memories)");
            } else {
                for m in rows {
                    let pin = if m.pinned { "*" } else { "" };
                    println!(
                        "M:{}{pin} [{}] {} — {}",
                        m.memory_id, m.kind, m.subject, m.summary
                    );
                }
            }
        }
        Command::Inspect {
            id,
            project,
            json,
            show_source,
        } => {
            let (vault, _, project_root) = open_bound_vault(&home, project, false)?;
            if id
                .get(..2)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("C:"))
            {
                let event_id = vault.resolve_event_id(&id[2..])?;
                let event = vault
                    .read_captured_event(&event_id)?
                    .ok_or("visible captured event was not found")?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&event)?);
                } else {
                    let date = event.observed_at.get(..10).unwrap_or(&event.observed_at);
                    println!(
                        "C:{} [{} {} {}]",
                        event.event_id, event.client, date, event.role
                    );
                    println!("Chat: {}", event.chat_id);
                    println!("{}", event.text);
                }
            } else {
                let view = vault.inspect_memory(
                    id.trim_start_matches("M:"),
                    project_root
                        .as_deref()
                        .ok_or("project registration missing")?,
                    show_source,
                )?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&view)?);
                } else {
                    println!(
                        "M:{} [{}] {}",
                        view.memory.memory_id, view.memory.status, view.memory.subject
                    );
                    println!("{}", view.memory.summary);
                    println!("Saved {} | {}", view.memory.created_at, view.memory.source);
                    for proposal_id in view.proposal_ids {
                        println!("Accepted proposal P:{proposal_id}");
                    }
                    if view.evidence.is_empty() {
                        println!("No source locator was recorded.");
                    }
                    for item in view.evidence {
                        println!(
                            "{} [{}] {}",
                            item.source_type, item.current_status, item.locator
                        );
                        if let Some(hash) = item.expected_sha256 {
                            println!("  SHA-256 {hash}");
                        }
                        if let Some(excerpt) = item.content_preview {
                            if let Some(note) = item.preview_note {
                                println!("  Excerpt note: {note}");
                            }
                            println!("  Source excerpt:\n{excerpt}");
                        }
                    }
                    for link in view.relations {
                        println!(
                            "{} M:{} [{}] {}",
                            link.relation,
                            link.related_memory_id,
                            link.related_status,
                            link.related_subject
                        );
                    }
                }
            }
        }
        Command::Review(args) => return args.execute(&home),
        Command::Metrics { project } => {
            let root = project.unwrap_or(std::env::current_dir()?);
            println!("{}", memorycore::review::metrics(&home, &root)?);
        }
        Command::Browse {
            project,
            topic,
            kind,
            limit,
            offset,
            tokens,
        } => {
            use std::fmt::Write as _;
            let (vault, _, root) = open_bound_vault(&home, project, false)?;
            let mut output = String::new();
            if kind.as_deref() == Some("captured") {
                let events = if let Some(query) = &topic {
                    vault.search_captured_page(query, limit, offset, 160)?
                } else {
                    vault.recent_captured_page(limit, offset, 160)?
                };
                if events.is_empty() {
                    output.push_str("No matching visible captured turns.\n");
                }
                for event in events {
                    writeln!(
                        output,
                        "C:{} [{} {}] {}",
                        event.event_id, event.client, event.role, event.text
                    )?;
                }
            } else {
                let groups =
                    vault.browse_topics_page(topic.as_deref(), kind.as_deref(), limit, offset)?;
                if groups.is_empty() {
                    output.push_str("No matching reviewed memories.\n");
                } else if topic.is_none() && kind.is_none() {
                    output.push_str("Topics (use --topic to view reviewed memories)\n");
                    for group in groups {
                        writeln!(output, "{} ({})", group.topic, group.memory_count)?;
                    }
                } else {
                    for mut group in groups {
                        vault.guard_recall_sources(
                            &mut group.memories,
                            root.as_deref().ok_or("project registration missing")?,
                        )?;
                        writeln!(output, "{}", group.topic)?;
                        for memory in group.memories {
                            writeln!(
                                output,
                                "  M:{} [{} {}] [{}] {}",
                                memory.memory_id,
                                memory.kind,
                                memory.status,
                                memory.updated_at.get(..10).unwrap_or(&memory.updated_at),
                                memory.subject
                            )?;
                        }
                    }
                }
            }
            print!("{}", memorycore::format::fit_token_budget(&output, tokens));
        }
        Command::Chats {
            project,
            client,
            limit,
            offset,
            json,
        } => {
            let (vault, name, _) = open_bound_vault(&home, project, false)?;
            let chats = vault.list_chats(client.as_deref(), limit, offset)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&chats)?);
            } else if chats.is_empty() {
                println!("({name}: no matching captured chats)");
            } else {
                for chat in chats {
                    let state = if chat.excluded {
                        "excluded"
                    } else {
                        "included"
                    };
                    let last = chat
                        .last_activity_at
                        .get(..19)
                        .unwrap_or(&chat.last_activity_at);
                    println!(
                        "{} {} [{}] events={} visible_turns={} last={}",
                        chat.client,
                        chat.chat_id,
                        state,
                        chat.event_count,
                        chat.visible_turns,
                        last
                    );
                }
            }
        }
        Command::ChatPolicy {
            project,
            client,
            chat,
            exclude,
            include,
        } => {
            let (vault, _) = open_target_vault(&home, project, false)?;
            if exclude || include {
                vault.set_chat_excluded(&client, &chat, exclude)?;
            }
            let excluded = vault.chat_exclusion_status(&client, &chat)?;
            println!(
                "Chat capture and visibility: {}",
                if excluded { "excluded" } else { "included" }
            );
            if exclude {
                println!(
                    "Previously curated memories and existing backups retain their own lifecycle."
                );
            }
        }
        Command::Forget {
            memory_id,
            project,
            prefs,
        } => {
            let (vault, slug) = open_target_vault(&home, project, prefs)?;
            let id = vault.set_curated_visibility(&memory_id, false)?;
            refresh_after_status_change(&home, &slug, prefs, "forgotten")?;
            println!("forgotten M:{id}");
        }
        Command::Unforget {
            memory_id,
            project,
            prefs,
        } => {
            let (vault, slug) = open_target_vault(&home, project, prefs)?;
            let id = vault.set_curated_visibility(&memory_id, true)?;
            refresh_after_status_change(&home, &slug, prefs, "restored")?;
            println!("restored M:{id}");
        }
        Command::History { event_id, project } => {
            let (vault, _) = open_target_vault(&home, project, false)?;
            let event_id = vault.resolve_event_id(event_id.trim_start_matches("C:"))?;
            match vault.read_captured_event(&event_id)? {
                Some(ev) => println!(
                    "[{} {} {}]\n{}",
                    ev.client, ev.observed_at, ev.role, ev.text
                ),
                None => return Err(format!("event not found: {event_id}").into()),
            }
        }
        Command::Proposals { project, status } => {
            let (vault, _) = open_target_vault(&home, project, false)?;
            let list = vault.list_proposals(&status, 20)?;
            print!("{}", format_proposals_text(&list));
        }
        Command::Accept {
            proposal_id,
            review_digest,
            pin,
            project,
        } => {
            let mut cfg = home.load_config()?;
            let raw_p = project
                .or_else(|| std::env::current_dir().ok())
                .ok_or("project path required")?;
            let root = home.resolve_project_root(&raw_p, &cfg)?;
            let entry = home.ensure_project_registered(&mut cfg, &root, None)?;
            let (d, s) = home.vault_dir_for_entry(&entry);
            let vault = Vault::open(d, s)?;
            let mut engine = SemanticEngine::new(home.models_dir(), home.bin_dir());
            let rec = vault.accept_proposal(
                &proposal_id,
                &review_digest,
                pin,
                Some(&mut engine),
                cfg.max_rolling_backups,
            )?;
            engine.unload();
            compile_project_brief(&home, &cfg, &entry).map_err(|e| {
                format!(
                    "proposal accepted as {}, but its brief could not be refreshed: {e}",
                    rec.memory_id
                )
            })?;
            println!(
                "accepted P:{proposal_id} -> M:{} ({})",
                &rec.memory_id[..8],
                rec.subject
            );
        }
        Command::Reject {
            proposal_id,
            review_digest,
            project,
        } => {
            let (vault, _) = open_target_vault(&home, project, false)?;
            vault.reject_proposal(&proposal_id, &review_digest)?;
            println!("rejected P:{proposal_id}");
        }
        Command::Ingest {
            client,
            chat,
            role,
            text,
            external,
            project,
        } => {
            if role != "user" && role != "assistant" {
                return Err("role must be 'user' or 'assistant'".into());
            }
            let mut cfg = home.load_config()?;
            let raw_p = project
                .or_else(|| std::env::current_dir().ok())
                .ok_or("project path required")?;
            let root = home.resolve_project_root(&raw_p, &cfg)?;
            let entry = home.ensure_project_registered(&mut cfg, &root, None)?;
            let (d, s) = home.vault_dir_for_entry(&entry);
            let mut vault = Vault::open(d, s)?;
            let ts = memorycore::utc_now();
            let stream_id = sha256_str(&format!("cli-ingest\0{client}\0{chat}"));
            let eid = sha256_str(&format!("{stream_id}\0{ts}\0{text}"));
            let ins = vault.append_capture_batch(
                &stream_id,
                &chat,
                &client,
                &stream_id,
                text.len() as i64,
                &[(eid, role, ts, text, external)],
            )?;
            println!("ingested={ins} scope={}", entry.slug);
        }
        Command::Workstation(command) => return run_workstation(home, command),
    }
    Ok(std::process::ExitCode::SUCCESS)
}

#[inline(never)]
fn run_workstation(home: Home, command: WorkstationCommand) -> McResult<std::process::ExitCode> {
    match command {
        WorkstationCommand::Status { project, json } => {
            let cfg = home.load_config()?;
            let adapters = detect_adapters(&home);
            let detected_names: Vec<&str> = adapters
                .iter()
                .filter(|a| a.detected)
                .map(|a| a.id)
                .collect();
            let mut eng = SemanticEngine::new(home.models_dir(), home.bin_dir());
            let model_id = eng.model_identity();
            let vault_stats = if let Some(p) = project.or_else(|| std::env::current_dir().ok()) {
                if let Ok(root) = home.resolve_project_root(&p, &cfg) {
                    // A restored project keeps its original vault ID across path remaps.
                    let project_key = memorycore::home::normalize_path_key(&root);
                    let (d, s) = cfg
                        .projects
                        .values()
                        .find(|entry| {
                            memorycore::home::normalize_path_key(Path::new(&entry.path))
                                == project_key
                        })
                        .map(|entry| home.vault_dir_for_entry(entry))
                        .unwrap_or_else(|| home.vault_dir_for("project", &root));
                    if d.join("vault.sqlite3").is_file() {
                        Some(Vault::open(d, s)?.stats()?)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let total_mb = dir_bytes(&home.root) as f64 / (1024.0 * 1024.0);
            let daemon_status: Option<serde_json::Value> =
                fs::read_to_string(home.state_dir().join("daemon-status.json"))
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok());
            let daemon_locked = is_daemon_lock_held(&home.state_dir().join("daemon.lock"));
            let payload = serde_json::json!({
                "version": VERSION,
                "profile": PROFILE_NAME,
                "home": home.root,
                "encrypted": cfg!(feature = "sqlcipher"),
                "semantic_model": model_id,
                "semantic_mode": eng.actual_mode(),
                "registered_projects": cfg.projects.len(),
                "total_disk_mb": (total_mb * 100.0).round() / 100.0,
                "detected_ai_programs": detected_names,
                "daemon_running": daemon_locked,
                "daemon_last_cycle": daemon_status,
                "current_project": vault_stats,
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("MemoryCore v{VERSION} ({PROFILE_NAME})");
                println!("  Home:      {}", home.root.display());
                println!(
                    "  Encrypted: {} (SQLCipher + Windows DPAPI)",
                    cfg!(feature = "sqlcipher")
                );
                println!("  Semantic:  {} ({model_id})", eng.actual_mode());
                println!(
                    "  Disk used: {total_mb:.2} MB ({} registered projects)",
                    cfg.projects.len()
                );
                println!("  AI apps:   {}", detected_names.join(", "));
                if let Some(ds) = &daemon_status {
                    let pid = ds.get("pid").and_then(|v| v.as_u64()).unwrap_or(0);
                    let at = ds.get("checked_at").and_then(|v| v.as_str()).unwrap_or("-");
                    let state = if daemon_locked {
                        "RUNNING"
                    } else {
                        "idle/stopped"
                    };
                    println!("  Daemon:    {state} (pid={pid}, last_cycle={at})");
                } else {
                    println!(
                        "  Daemon:    {}",
                        if daemon_locked {
                            "RUNNING"
                        } else {
                            "not started"
                        }
                    );
                }
                if let Some(st) = vault_stats {
                    println!(
                        "  Vault:     curated={} (pin={}) | captured={} ({} chats) | pending_proposals={} | db={} KB",
                        st.curated_active,
                        st.curated_pinned,
                        st.captured_events,
                        st.captured_chats,
                        st.pending_proposals,
                        st.db_bytes / 1024
                    );
                }
            }
        }
        WorkstationCommand::Daemon {
            once,
            interval,
            max_files,
        } => {
            let _lock = acquire_daemon_lock(&home.state_dir().join("daemon.lock"))?;
            let mut failures = 0;
            let mut recoveries = 0u64;
            let mut cycles = 0u64;
            loop {
                let started = std::time::Instant::now();
                let path = home.state_dir().join("daemon-status.json");
                let cycle = (|| -> McResult<()> {
                    let mut cfg = home.load_config()?;
                    let summary = run_capture_and_consolidation(&home, &mut cfg, max_files, None)?;
                    recoveries += u64::from(summary.rotation_recovered);
                    let mut status = serde_json::to_value(&summary)?;
                    let briefs = compile_all_briefs(&home, &cfg);
                    status["brief_refresh_ok"] = serde_json::json!(briefs.is_ok());
                    status["schema_version"] = 1.into();
                    status["cycle_ms"] = (started.elapsed().as_millis() as u64).into();
                    status["cycles_since_start"] = (cycles + 1).into();
                    status["cursor_repairs_since_start"] = recoveries.into();
                    status["completed_at"] = memorycore::utc_now().into();
                    let bytes = serde_json::to_vec_pretty(&status)?;
                    atomic_write(&path, &bytes)?;
                    if once {
                        println!("{}", String::from_utf8(bytes)?);
                        briefs?;
                    }
                    Ok(())
                })();
                if let Err(error) = cycle {
                    if once || failures >= 2 {
                        return Err(error);
                    }
                    failures += 1;
                    std::thread::sleep(Duration::from_secs(5 * failures));
                    continue;
                }
                failures = 0;
                cycles += 1;
                if once {
                    break;
                }
                std::thread::sleep(Duration::from_secs(interval.clamp(5, 300)));
            }
        }
        WorkstationCommand::Mcp { project } => {
            serve_stdio(home, project)?;
        }
        WorkstationCommand::Adapters => {
            for a in detect_adapters(&home) {
                let mark = if a.detected { "DETECTED" } else { "absent  " };
                println!(
                    "[{mark}] {:<18} {:<36} -> {}",
                    a.id,
                    a.name,
                    a.markdown_file.display()
                );
            }
        }
        WorkstationCommand::Init {
            path,
            pointer_only,
            compiled,
            apply,
        } => {
            let target = path
                .or_else(|| std::env::current_dir().ok())
                .ok_or("project path required")?;
            let mut cfg = home.load_config()?;
            let root = home.resolve_project_root(&target, &cfg)?;
            let override_mode = if pointer_only {
                Some(BriefMode::PointerOnly)
            } else if compiled {
                Some(BriefMode::Compiled)
            } else {
                None
            };
            let entry = home.ensure_project_registered(&mut cfg, &root, override_mode)?;
            let brief = compile_project_brief(&home, &cfg, &entry)?;
            let sync = sync_project_instruction(&home, &entry, !apply)?;
            println!(
                "project={} mode={:?} brief_tokens={} markdown={} ({}{})",
                entry.slug,
                entry.brief_mode,
                brief.tokens,
                sync.target.display(),
                sync.action,
                if apply {
                    ""
                } else {
                    " [dry-run; pass --apply to write]"
                }
            );
        }
        WorkstationCommand::Sync {
            apply,
            projects,
            include_undetected,
            only,
        } => {
            let cfg = home.load_config()?;
            let briefs = compile_all_briefs(&home, &cfg)?;
            let filter: Option<Vec<String>> = only.map(|s| {
                s.split(',')
                    .map(|x| x.trim().to_owned())
                    .filter(|x| !x.is_empty())
                    .collect()
            });
            let mut actions =
                sync_global_adapters(&home, include_undetected, filter.as_deref(), !apply)?;
            if projects {
                actions.extend(sync_all_project_instructions(&home, &cfg, !apply)?);
            }
            println!(
                "Briefs compiled: {} ({} non-sensitive, {} pointer_only)",
                briefs.len(),
                briefs.iter().filter(|b| b.path.is_some()).count(),
                briefs.iter().filter(|b| b.path.is_none()).count()
            );
            for a in actions {
                println!(
                    "  [{:<20}] {:<18} ({} tok) {}",
                    a.action,
                    a.adapter_id,
                    a.tokens,
                    a.target.display()
                );
            }
            if !apply {
                println!("Dry run only — pass --apply to update markdown pointer blocks safely.");
            }
        }
        WorkstationCommand::Setup { auto: _, apply } => {
            let cfg = home.load_config()?;
            let briefs = compile_all_briefs(&home, &cfg)?;
            let actions = sync_global_adapters(&home, false, None, !apply)?;
            println!(
                "MemoryCore v{VERSION} central hub ready at {}",
                home.root.display()
            );
            println!("  Briefs prepared: {}", briefs.len());
            for a in &actions {
                if a.action != "skipped_not_detected" {
                    println!(
                        "  Adapter {:<18}: {} -> {}",
                        a.adapter_id,
                        a.action,
                        a.target.display()
                    );
                }
            }
            if !apply {
                println!(
                    "Dry run — re-run `mc setup --auto --apply` to write managed pointer blocks."
                );
            }
        }
        WorkstationCommand::Inventory { json } => {
            let cfg = home.load_config()?;
            let (bp, _) = scan_workstation(&home, &cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&bp)?);
            } else {
                println!(
                    "MemoryCore v{VERSION} Workstation Inventory ({}):",
                    bp.source_memorycore_home
                );
                println!(
                    "  AI programs ({}): {}",
                    bp.ai_programs.len(),
                    bp.ai_programs
                        .iter()
                        .map(|a| a.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                println!("  Markdown rules/instructions: {}", bp.markdown_files.len());
                println!("  Skills discovered:           {}", bp.skills.len());
                println!("  MCP servers discovered:      {}", bp.mcp_servers.len());
                println!("  Plugins / marketplaces:      {}", bp.plugins.len());
                println!("  Harnesses / hooks:           {}", bp.harnesses.len());
                println!("  Projects mapped:             {}", bp.projects.len());
                println!(
                    "  Scrubbed secret fields:      {}",
                    bp.secrets_to_reenter.len()
                );
            }
        }
        WorkstationCommand::Backup {
            out,
            passphrase_env,
            passphrase,
            include_models,
            vaults_only,
        } => {
            let pass = resolve_passphrase(passphrase, &passphrase_env)?;
            let rep = export_pack_full(&home, &out, &pass, include_models, !vaults_only)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        WorkstationCommand::Restore {
            archive,
            passphrase_env,
            passphrase,
            remaps,
            apply,
            recreate_project_dirs,
            vaults_only,
            user_home,
        } => {
            let pass = resolve_passphrase(passphrase, &passphrase_env)?;
            let parsed_remaps = parse_remaps(&remaps)?;
            let sync_adapters = apply && user_home.is_none();
            let rep = restore_pack(
                &archive,
                &home,
                &RestoreOptions {
                    passphrase: &pass,
                    remaps: &parsed_remaps,
                    apply,
                    restore_workstation: !vaults_only,
                    recreate_project_dirs,
                    target_user_home: user_home,
                    sync_adapters,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        WorkstationCommand::Export {
            out,
            passphrase_env,
            passphrase,
            include_models,
        } => {
            let pass = resolve_passphrase(passphrase, &passphrase_env)?;
            let rep = export_pack(&home, &out, &pass, include_models)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        WorkstationCommand::Import {
            archive,
            passphrase_env,
            passphrase,
            remaps,
        } => {
            let pass = resolve_passphrase(passphrase, &passphrase_env)?;
            let parsed_remaps = parse_remaps(&remaps)?;
            let rep = import_pack(&archive, &home, &pass, &parsed_remaps)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        WorkstationCommand::UpgradeV1 { from } => {
            let rep = import_from_v1(&home, &from)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        WorkstationCommand::BenchTokens => {
            let v2_slim_schema = serde_json::to_string(&slim_tool_schema())?;
            let v2_slim_tokens = estimate_tokens(&v2_slim_schema);
            let v2_cli_pointer = render_global_pointer(&home);
            let v2_cli_tokens = estimate_tokens(&v2_cli_pointer);

            println!(
                "MemoryCore v{VERSION} context sizes (estimated before host wrapping or caching)"
            );
            println!(
                "Optional MCP schema: {} bytes, ~{v2_slim_tokens} tokens",
                v2_slim_schema.len()
            );
            println!(
                "Markdown pointer: {} bytes, ~{v2_cli_tokens} tokens when loaded",
                v2_cli_pointer.len()
            );
            println!(
                "CLI-only operation registers no MCP schema. Local consolidation makes no LLM calls."
            );
        }
    }
    Ok(std::process::ExitCode::SUCCESS)
}

fn open_target_vault(
    home: &Home,
    project: Option<PathBuf>,
    prefs: bool,
) -> McResult<(Vault, String)> {
    let (vault, name, _) = open_bound_vault(home, project, prefs)?;
    Ok((vault, name))
}

fn open_bound_vault(
    home: &Home,
    project: Option<PathBuf>,
    prefs: bool,
) -> McResult<(Vault, String, Option<PathBuf>)> {
    if prefs {
        let (d, s) = home.prefs_vault_dir();
        return Ok((Vault::open(d, s)?, "user_preferences".into(), None));
    }
    let mut cfg = home.load_config()?;
    let raw_p = project
        .or_else(|| std::env::current_dir().ok())
        .ok_or("project path required")?;
    let root = home.resolve_project_root(&raw_p, &cfg)?;
    let entry = home.ensure_project_registered(&mut cfg, &root, None)?;
    let (d, s) = home.vault_dir_for_entry(&entry);
    Ok((
        Vault::open(d, s)?,
        entry.slug,
        Some(PathBuf::from(entry.path)),
    ))
}

fn refresh_after_status_change(home: &Home, slug: &str, prefs: bool, state: &str) -> McResult<()> {
    let refresh = || -> McResult<()> {
        if prefs {
            compile_user_prefs_brief(home)?;
        } else {
            let cfg = home.load_config()?;
            let entry = cfg
                .projects
                .get(slug)
                .ok_or("project registration missing")?;
            compile_project_brief(home, &cfg, entry)?;
        }
        Ok(())
    };
    refresh().map_err(|e| {
        format!("memory {state} in the vault, but the brief could not be refreshed: {e}").into()
    })
}

fn resolve_passphrase(direct: Option<String>, env_name: &str) -> McResult<String> {
    if let Some(p) = direct {
        return Ok(p);
    }
    if let Ok(p) = std::env::var(env_name)
        && !p.is_empty()
    {
        return Ok(p);
    }
    Err(format!("migration passphrase required via --passphrase or env {env_name}").into())
}

fn parse_remaps(items: &[String]) -> McResult<Vec<(String, String)>> {
    let mut out = Vec::new();
    for item in items {
        let (from, to) = item
            .split_once('=')
            .ok_or_else(|| format!("invalid --remap '{item}'; expected OLD=NEW"))?;
        out.push((from.to_owned(), to.to_owned()));
    }
    Ok(out)
}

fn dir_bytes(path: &std::path::Path) -> u64 {
    let Ok(rd) = fs::read_dir(path) else {
        return 0;
    };
    let mut sum = 0u64;
    for e in rd.flatten() {
        let p = e.path();
        if let Ok(m) = fs::symlink_metadata(&p) {
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                sum = sum.saturating_add(dir_bytes(&p));
            } else {
                sum = sum.saturating_add(m.len());
            }
        }
    }
    sum
}

#[cfg(windows)]
fn acquire_daemon_lock(lock_path: &std::path::Path) -> McResult<fs::File> {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .share_mode(0)
        .open(lock_path)
        .map_err(|e| {
            format!(
                "another MemoryCore daemon is already running ({}): {e}",
                lock_path.display()
            )
        })?;
    let _ = write!(f, "{}", std::process::id());
    let _ = f.flush();
    Ok(f)
}

#[cfg(not(windows))]
fn acquire_daemon_lock(lock_path: &std::path::Path) -> McResult<fs::File> {
    use std::io::Write;
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(lock_path)?;
    let _ = write!(f, "{}", std::process::id());
    Ok(f)
}

#[cfg(windows)]
fn is_daemon_lock_held(lock_path: &std::path::Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    if !lock_path.exists() {
        return false;
    }
    match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(lock_path)
    {
        Ok(_) => false,
        Err(e) => e.raw_os_error() == Some(32) || e.kind() == std::io::ErrorKind::PermissionDenied,
    }
}

#[cfg(not(windows))]
fn is_daemon_lock_held(lock_path: &std::path::Path) -> bool {
    lock_path.exists()
}
