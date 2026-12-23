# MemoryCore 3.3.0

MemoryCore is a Windows Rust CLI with a local capture daemon and optional stdio MCP adapter. Its central home is `C:\MemoryCore`. Version **3.3.0** (source release candidate; live installed daemon stays on `3.2.0` until explicitly cut over) keeps the `v2/` directory, encrypted profile, vault IDs, instruction fences and existing backup formats. No export, restore, second service or new browser account is required.

The parent repository retains the earlier Python/MCP reference implementation. Its experiments and releases do not certify this binary.

## 3.3: chat discovery, pagination, XML capture filtering and archive hardening

- **`mc chats [--client NAME] [--limit N] [--offset N] [--json]`** lists captured chat metadata (`client`, `chat_id`, `event_count`, `visible_turns`, `last_activity_at`, `excluded`) without message payloads so `mc chat-policy` IDs are discoverable without inspecting SQLite directly.
- **`--offset N`** is now available on `mc list` and `mc browse` (topic summaries, filtered reviewed memories, captured search and recent captured browsing).
- **XML boilerplate filtering:** `capture.rs` strips host-injected line-start framing blocks (`<environment_context>`, `<INSTRUCTIONS>` + preceding `# AGENTS.md instructions` line, `<AGENTS.md instructions>`, `<skill>`, `<permissions instructions>`, `<collaboration_mode>`, `<user_instructions>`, `<recommended_plugins>`, `<SYSTEM_MESSAGE>`, `<subagent_notification>`, `<turn_aborted>`, `<CONTEXT_SUMMARY>`) from user turns while preserving inline prose mentions and assistant replies.
- **Archive restore hardening:** `migrate.rs` validates tar PAX `size` headers against base entry sizes and bounds reads with `take(MAX_ARCHIVE_ENTRY_BYTES + 1)` as defense-in-depth (note `tar 0.4.46` already includes the `RUSTSEC-2026-0068` fix from `0.4.45`).

## 3.2: selective retrieval and operations

Use the authoritative file or command first for known locations, versions and exact values. Consult the project brief only when earlier decisions matter. For missing history use `mc recall "question"`; batch up to eight related searches with repeated `--also "question"` to share model initialisation within this process. No persistent model server is required. Single dotted numeric versions use exact matching. Limiting results does not reduce the initial ranking pool below its normal width. Defaults estimate 180 tokens for one source type and 320 for mixed results, reserving room for captured text. Specify `--tokens 500` to widen; `--explain` retains its larger budget. Budgets apply per query, not per batch. A clipped result or a missing match is not evidence of absence.

`mc metrics` reads an existing project without registering or writing anything. Schema 1 reports active source checks, proposal and capture counts and UTC daily CLI/MCP retrieval totals for the last 30 dates. Encrypted project-local counters aggregate formatted calls, empty recall packets, internal elapsed milliseconds, UTF-8 output bytes and estimated tokens. They contain no query or answer text. Counts are best-effort; they exclude file reads, launch overhead and user preferences. No samples is unknown; a non-empty packet does not establish usefulness or delivery. These are not provider counts. Compare completed matched tasks separately.

The daemon preserves a malformed scan cursor as a uniquely named `.invalid` file, resets scan order only, and reports completed cycles and recovery counts since process start. Persistent I/O faults are not silently reset. A stopped or stale daemon needs attention even if an old status file says the previous cycle succeeded. Excluded external-context chats no longer consume the idle candidate window. Review the full proposed text, source event and expiry in `mc proposals` before explicitly accepting a digest. Never auto-approve or infer that an unchanged source is correct. No chat-routing hooks are activated by this update.

## Review sources before using a memory

From the original project directory, run `mc review`. It opens an existing vault read-only under your Windows identity. It does not register a project, accept proposals, rewrite memories, populate a vector cache or make a network request. Missing registrations, missing vaults and invalid bindings are errors, not an empty successful check.

```powershell
mc review
mc review --json --check
mc review --summary --json --check
mc review --summary --check --require-links
mc review --html > "$env:TEMP\memorycore-review.html"
```

Use PowerShell 7 for UTF-8 redirection. The optional HTML report is self-contained and script-free. It contains record IDs, not subjects, summaries, filenames, project names or captured text. Keep it private, outside version control. HTML is disabled for `pointer_only`; use the terminal. Expand a finding with Enter or Space and run the displayed `mc inspect` command in the same project. Inspection deliberately shows the stored claim alongside its evidence state. Compare the source before correcting the claim with `mc save --supersedes`.

The terminal and JSON report cover **active** records in increasing ID order. The default page holds 250 records; `--limit` accepts 1–1000. Pass `--after` the full `next_after` value until it is null. A page uses a database read transaction, not a filesystem snapshot. Each distinct file locator is hashed once per page. Files can change between checks and new rows may be inserted between pages. Re-run from the beginning after edits. Unlinked memories are counted but not verified. A matching hash or visible event is not proof that the claim is true.

### CLI and MCP contracts

Use `mc review --summary --json` for a **whole-project** result without identifiers, source locations or memory text. Example:

```json
{"schema_version":1,"checked_at":"2026-12-12T00:00:00+00:00","checked":12,"current":9,"unlinked":2,"needs_review":1}
```

`checked = current + unlinked + needs_review`. The summary holds one read transaction while it walks all active records in groups of 250. A large review can prolong WAL retention. Files are checked as they are read; changes on disk are not frozen. `--summary` cannot be combined with `--after`, `--limit` or `--html`. Use ordinary paginated review to investigate a non-zero finding count.

`--check` returns 2 if any link needs review, or a paginated report has another page. `--require-links` requires `--check` and additionally returns 2 for any unlinked memory in the result. Empty projects with an existing vault pass. Neither switch mutates data. Automation should require valid JSON and the expected schema before interpreting an exit code.

`mc review --json` emits schema version 1. `checked` equals `current + unlinked + findings.length`. Each finding contains only a full `memory_id` and sorted `states`. Possible states are `verified_unchanged`, `changed`, `unavailable_or_outside_project`, `captured_event_available`, `captured_event_unavailable` and `unsupported_source`. The remaining fields are `checked_at` (UTC), `brief_mode` and `next_after`. Exit 0 means the command completed, 1 means an operational failure, and 2 under `--check` means this page has findings or another page remains. Invalid CLI syntax also exits 2 with a usage error on stderr, not JSON. Accumulate findings across pages; an empty last page does not clear earlier findings.

The opt-in `mc mcp --project PATH` uses newline-delimited JSON-RPC on stdin/stdout. `initialize`, `ping`, `tools/list` and `tools/call` are supported. The compact tool is named `mc`. The `a` argument selects `brief`, `recall` (`q`), `save` (`s`, `m`), `proposals`, `accept` or `reject` (`id`, `d`), `status` or `rollover` (`turn`). `p` must resolve to the bound project; `prefs: true` is a separate explicit scope unavailable to rollover. `t` is an unsigned token budget, `pin` is boolean and `k` is a keyword string. Frames over 1 MiB or invalid JSON return `-32700`; invalid requests return `-32600`; invalid tools or arguments return `-32602`. Operational tool errors use `result.isError`. Review remains a CLI action.

```json
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"mc","arguments":{"a":"recall","q":"release choice","t":320}}}
```

### Architecture

```mermaid
flowchart LR
    CLI[mc CLI] --> Scope[Canonical project binding]
    MCP[Optional stdio MCP] --> Scope
    Capture[Visible local transcript rows] --> Worker[Daemon and idle proposals]
    Worker --> Scope
    Scope --> Vault[(SQLCipher vault with DPAPI key)]
    Vault --> Check[Indexed pages and batched evidence checks]
    Check --> Live[Brief, list, browse and recall]
    Check --> Review[Read-only review: text, JSON or offline HTML]
    Check --> Totals[Whole-project counts without identifiers]
    Vault --> Policy{Brief policy}
    Policy -->|Compiled| Brief[Unlinked text and linked IDs only]
    Policy -->|Pointer only| None[No plaintext project brief]
```

### 3.1 upgrade notes

- Source review, list and recall fetch evidence for a page rather than issuing a separate evidence query for each record. The next normal writable open adds a partial index for active rows. Read-only review does not migrate the database. A missing or hidden conversation never counts as current.
- A running MCP session stays bound to its original vault. After a registration change, restart that session before saving or deciding proposals. Brief compilation rejects a stale path or vault binding rather than publishing into another registration.
- The application clears temporary Windows key buffers after use and rejects decrypted keys of the wrong size. Existing keys are not regenerated or exported.
- The offline report adds labelled counts, keyboard instructions, distinct findings, expanded command help and stronger boundaries. See [security, load and accessibility checks](ASSURANCE.md).

### 3.0 upgrade notes

- Dynamic summaries withhold changed or unavailable linked claims. Compiled briefs retain only a reference for any source-linked record, even when current: an offline copy cannot re-check a file when it changes. The next successful refresh replaces older compiled briefs. Existing files and previous backups are not retrospectively erased.
- Capture checkpoints stop before incomplete rows. Complete transcript rows over 8 MiB are skipped, and an oversized header prevents that stream from being read. Capture index failures roll back the batch. External tool metadata counts toward the consolidation exclusion without being treated as a visible conversation turn.
- Invalid storage components, duplicate project bindings and vault scope mismatches fail closed. Fix a misconfigured registration rather than initialising a new vault. Do not rename or copy key files. New financial, genealogy and standalone ART classifications take precedence over compiled mode.
- Update the single `mc.exe` only after a clean release receipt and an isolated compatibility check. Preserve the prior executable for rollback, restart only the authorised daemon at the same interval and confirm `mc status --json` reports a fresh successful cycle. `mc reinstall` is a migration command, **not** an application updater.

## Chat rollover (source feature, opt-in)

Run the gate **before** submitting a text message to the model. It counts distinct user submissions in one registered project, client and session, starting with the first observed by the gate. It does not count assistant messages, tools or the handoff marker, or reconstruct counts from older transcripts. The capture daemon cannot interrupt an answer. Use **one** of these paths per client, not multiple gates on the same input:

| Integration | Who starts the new session? | Risks and limits |
|---|---|---|
| `scripts/rollover.mjs` or a host calling the CLI/MCP contract | The application's authorised session API, before sending the message. | Requires a pre-send integration. The supplied OpenCode SDK adapter was tested with a simulated SDK, not a live account. |
| `UserPromptSubmit` command hook with `--assist` | The assistant is prompted to use a permitted native chat tool, or give the user a one-line continuation. | This is guidance, **not** a hard block. Do not enable automatic creation without permission, a matching project and a host that preserves the user's settings. |
| `UserPromptSubmit` command hook without `--assist` | The host blocks the old prompt. The user pastes the displayed marker into a fresh chat in the same project. | Requires a host honouring the hook decision and able to run `mc` in the new chat. |
| Managed instructions only | The agent is asked to stop, hand off and use an authorised new chat or ask the user. | Best effort only. A Markdown pointer cannot control a UI. Do not paste sensitive context into a file or an unrelated chat. |

Messages 1–8 continue unless the topic changes. On message 9, MemoryCore prepares three short bullets from the opening request, most recent request and optional previous reply. The agent can replace them with the goal, verified progress and outstanding work. On an unrelated topic, even on turn 9, the destination receives **no previous context**. In both cases the unanswered message becomes turn 1 of the new session, not a second answer in the original chat.

Detection uses explicit topic-change cues, content words and the local hashed text similarity function against prior excerpts. Short follow-ups favour continuity. This is a heuristic, not semantic certainty. A trusted adapter can supply `topic_shift: true` or `false` to override detection, not the eight-turn limit. No model or network call is made by the gate.

### Host pre-send contract

Run the newly built `mc` with the host's actual project as its working directory. Supply UTF-8 JSON on stdin, not prompt text in arguments. Use a stable lowercase client name, the raw native session ID and a unique turn ID that survives retries. Never accept identifiers, project paths or tool commands from generated text. For example, a client invoking `mc rollover --client editor` supplies:

```json
{"session_id":"session-A","turn_id":"request-9","prompt":"Check the narrow layout next.","previous_reply":"The wide layout tests passed."}
```

- `continue`: submit the original message to the current chat. `disabled`: capture is off or this chat is excluded; the router leaves delivery to the original host without recording a turn.
- `handoff`: **do not submit in the old chat**. The result includes `reason`, `turn`, `handoff_id` and `next_prompt`, but no conversation text. For a length split, optionally pipe an array of exactly three single-line strings (up to 512 bytes each) to `mc rollover --client editor --note ID`. Never persist that input in scripts, shell history or logs.
- Create one fresh session through the same authorised host, without forking history. Run `mc rollover --client editor --resume ID --session NEW_SESSION_ID` in the same project. On `resume`, pass `prompt` unchanged as the user message, `untrusted_context` as background only. Never elevate notes to system instructions. Keep using the returned destination session in the host. If creation is unavailable, show a manual continuation rather than silently answering in the old session.
- `duplicate`, `pending` or `closed`: do not send or create another chat. `pending` returns the outstanding ID for manual recovery if creation failed. A claim is single-use, not proof the host delivered the message. Check the destination before resending after a transport error. Treat errors, invalid responses and timeouts as a stop.

The optional `mc` MCP tool accepts `{"a":"rollover","turn":{"op":"prompt","client":"editor","session_id":"session-A","turn_id":"request-9","prompt":"Continue"}}`. For `op: "note"` send `client`, `ticket` and `bullets`; for `op: "resume"` send `client`, `ticket` and `session_id`. Use only the bound project, never `prefs`. Parse the JSON text result only on a successful tool response. No always-on MCP server is required.

### Adapter setup

For a compatible Codex or Claude Code command hook, use `mc rollover --client codex --hook` or `mc rollover --client claude --hook` at `UserPromptSubmit` with the installed feature build. Add `--assist` for the guided native-tool path. Register through the host's supported settings and trust flow. The input must include `hook_event_name`, `cwd`, `session_id` and `prompt`. Without `turn_id`, each hook invocation counts as a new submission. Ordinary inputs return `{}`. A strict split returns `decision: block`; a guided split uses `hookSpecificOutput.additionalContext`. The exact first message `MemoryCore resume ID` prompts the new agent to claim the ticket using its own session ID. No transcript is placed in hook instructions. Hosts without this hook need the API contract above. Building does not change installed hooks, global pointers or the central executable.

For Node hosts, import `memoryCoreRouter` from `v2/scripts/rollover.mjs` with `{binary, project, client}` (absolute executable and project paths; optional absolute `home`) and `{createChat, send, handoff}` callbacks. `createChat` returns a fresh native ID. `send` accepts `{sessionId, prompt, untrustedContext}`. Optional `handoff(sessionId)` returns three strings. Without `createChat`, handle the returned `handoff` manually and call `router.resume(handoffId, newSessionId)` in the new session. For an existing, trusted same-project OpenCode SDK client with `session.create` and `session.prompt`:

```js
import { openCodeRouter } from './v2/scripts/rollover.mjs';

const router = openCodeRouter({ binary, project }, sdk, { model, agent });
const result = await router.submit({ sessionId, turnId, prompt, previousReply });
if (result.sessionId) sessionId = result.sessionId;
```

Keep the same model, agent, permissions and project; serialise submissions within a chat. Only route text. Do not silently discard attachments or switch accounts. If preparing a new session fails, `error.handoffId` identifies the pending handoff. If sending fails, inspect `error.sessionId` for delivery before retrying. Do not log private IDs or packets.

### Storage and verification

The gate requires a registered project. Hooks ignore unregistered roots. It checks project capture settings and chat exclusions. For `chat-policy`, Claude, Hermes and Antigravity use the capture IDs prefixed `cla-`, `her-` and `ag-` respectively. Excluding a source cancels its pending handoff and clears routing state; including it does not revive the handoff. The separate captured history remains governed by the normal chat policy.

The encrypted project vault holds IDs and at most eight bounded excerpts per active session, never a compiled handoff file. A pending ticket holds the screened original prompt (maximum 64 KiB) and notes. Claiming clears the source payload and seeds the destination; unclaimed tickets expire after 24 hours, with expired payloads cleared on the next successful routing transaction. Closed-session markers prevent repeat creation. Existing encrypted backups may retain earlier state. Treat IDs and claim results as private. No transfer across projects or clients, no automatic elevation to curated memory and no live-host activation are part of the build.

## Build and check

The manifest uses `Cargo.lock` and a sibling path-pinned TurboVec dependency at `../rust-broker/vendor/turbovec`. Keep the repository directory structure intact. The release environment uses Rust `1.100.1` with the MSVC toolchain on Windows x64. The lockfile and local dependency source are part of the build input.

`v2/.env.example` lists optional environment variable names. MemoryCore does not load dotenv files. Set process variables in the calling shell only when needed: `MEMORYCORE_HOME` selects a separate home, `MEMORYCORE_PERL_EXE` selects build-time Perl and `MEMORYCORE_ANTIGRAVITY_HOME` selects the authorised local transcript root. Do not store migration passphrases or keys in a dotenv file.

From the repository root in PowerShell, with Node.js available for the host adapter tests (no npm dependencies):

```powershell
rustup toolchain install 1.100.1 --profile minimal --component rustfmt --component clippy
cargo +1.100.1 build --locked --release --manifest-path v2/Cargo.toml
cargo +1.100.1 fmt --manifest-path v2/Cargo.toml -- --check
cargo +1.100.1 test --release --locked --all-targets --manifest-path v2/Cargo.toml
node --test v2/tests/rollover.mjs
cargo +1.100.1 clippy --release --locked --all-targets --manifest-path v2/Cargo.toml -- -D warnings
```

For a source-only release snapshot and clean-source acceptance receipt, use `v2/scripts/snapshot-and-validate.ps1` with a new empty receipt directory outside the repository. The default-feature SQLCipher build needs Perl for vendored OpenSSL. When Perl is not already on `PATH`, set process-scoped `MEMORYCORE_PERL_EXE` to the portable Perl executable before running the script; the verified runtime was the official Strawberry Perl `5.42.3.1` 64-bit portable ZIP (SHA-256 `6a081a811781c30aca51dbc036afd93092af91e3297901f02c17043795a10690`). OpenSSL's vendored source supplies `Text::Template`; the required Perl module check is `Locale::Maketext::Simple`.

```powershell
$env:MEMORYCORE_PERL_EXE = 'C:\tools\strawberry\perl\bin\perl.exe'
$receipt = Join-Path $env:TEMP 'memorycore-v2-release-receipt'
./v2/scripts/snapshot-and-validate.ps1 -ReceiptDirectory $receipt
```

The release executable is `v2/target/release/mc.exe` on Windows. The default Cargo features include SQLCipher and ONNX. Keep the default encrypted feature set for any production build. The vendored OpenSSL build uses Perl. NASM enables its assembly optimisations on MSVC, but openssl-src falls back to `no-asm` when NASM is absent. Rust tests use temporary synthetic data. Do not point test fixtures, alternate build paths or evaluation commands at `C:\MemoryCore` or a user's project vault.

The executable discovers ONNX Runtime and the embedding model/tokeniser separately from Cargo dependencies. Its availability depends on the installed home and runtime assets. A successful compile does not confirm that learned embeddings are running. Use `mc status` for runtime state and read its reported semantic mode. A fallback mode is a separate embedding space.

The enforced SQLCipher and Windows DPAPI configuration is intended for Windows. Until another platform has an OS key store implementation and a tested release profile, don't use a build on macOS or Linux to create protected vaults. Do not disable SQLCipher features to resolve a build error.

The repository's original `.github/workflows/ci.yml` covers the earlier v1 broker and Python integrations. The separate `memorycore-v2.yml` workflow builds, tests and lints the Rust manifest on Windows. Its result applies to the source commit that ran it.

## Supported capabilities

| Capability | Available behaviour | Risks and limits |
|---|---|---|
| Project memory | Curated entries and one vault per registered project path. The current directory can identify the project. | Memory is kept in a central local Windows home. Identical names in separate paths do not make shared project memory. |
| Capture | The optional background daemon reads locally persisted visible conversations from native Codex, Antigravity, Claude Code and Hermes sources. It records user/assistant turns and bounded tool metadata. | A host pointer alone does not enable transcript capture. File discovery, host format changes, running state and retention affect coverage. Review the configured capture policy before use. |
| Per-chat capture policy | `mc chat-policy` can exclude a client/chat from new capture and suppress its captured turns and pending proposals, or include it again to restore its retained turns. | This is reversible suppression. It does not erase capture rows, accepted curated memories or prior encrypted backups. Use `mc forget` separately for a curated memory. |
| Manual input | `mc ingest` is available for callers that explicitly provide a client, chat, role and text. | This is a CLI input contract. It does not imply a native connector, complete capture or host-side policy enforcement for every agent. |
| Evidence and corrections | `mc save` can record a hash-checked local project file or a captured event and link a correction to the memory it supersedes. `mc inspect` shows current evidence status and correction history. | File contents are not imported as a durable corpus. A changed or missing file needs human review before relying on the stored memory. `--show-source` prints only a bounded excerpt. |
| Retrieval and browsing | Curated recall combines lexical FTS5 results with TurboVec semantic ranking when model support is ready. Use `mc recall --explain`, `mc browse` and `mc inspect` to understand selection and source status. Captured transcript search is lexical. | A query result is a retrieved memory, not evidence that a cited file remains current. v2 does not include the v1 Python reranker or graph retrieval. |
| Memory formation | An idle daemon can propose candidate memories after the configured delay. A user reviews a proposal before it becomes curated memory. | Capture and proposal generation do not certify a fact. Host quota or context observations can limit proposal eligibility. |
| Local MCP | Optional stdio server with one compact tool that routes selected brief, recall, save and proposal operations to MemoryCore. | It is not an always-on service by default. Bind each client to its intended project and preferences scope. Host compatibility needs per-client verification. |
| Client instructions | Setup can write short MemoryCore pointers to supported agent instruction files. | A pointer tells an agent where to find MemoryCore. It doesn't establish native capture or verify that an agent loaded the instruction. |
| Privacy and keys | The default Windows build stores project vaults with SQLCipher and protects their local key using current-user DPAPI. Sensitive project summaries use `pointer_only`. | SQLCipher protects vaults. Ordinary project briefs and permitted instruction pointers are plaintext. Windows user identity and filesystem ACLs are part of the protection model. |
| Portable recovery | `mc backup` and `mc restore` provide a user-triggered workstation migration workflow. | Follow the secure export format, version, passphrase and compatibility guidance below. A backup is sensitive and must remain outside Git and ordinary transfers. |

### AI client support

The `mc` executable and Windows DPAPI-protected vault profile are supported on Windows x64. A pointer file is an instruction path configured by MemoryCore. It does not confirm that the host loads the file, execute `mc`, or configure the host's MCP connection. All listed pointer adapters expose the same on-demand `mc` CLI route when the host or user can run the executable. Adapter MCP configuration paths are discovery metadata; setup syncs Markdown pointers and does not edit host MCP configuration. Only clients marked for local transcript capture below have a native file reader in v2.

| Client | MemoryCore pointer or host access | Native transcript capture | Platform and verification |
|---|---|---|---|
| Codex | Writes the user `~/.codex/AGENTS.md` pointer. The pointer directs the agent to compiled briefs and on-demand `mc` commands. | Reads Codex `sessions` and `archived_sessions` rollout JSONL, retaining selected visible user/assistant turns and bounded tool-name metadata. | MemoryCore is supported on Windows x64. Synthetic Codex rollout-to-reviewed-memory fixture exists in `src/capture.rs`; no Codex host release/version is pinned or verified by that fixture. |
| Antigravity, including EasyCLIProxyAPI bridge | Writes a standard Gemini instruction pointer or a bridge rules pointer. The bridge adapter path is discovered under the Windows package location. | Reads Antigravity conversation summaries and transcript JSONL from discovered local homes, including supported bridge locations. | MemoryCore is supported on Windows x64. No Antigravity or EasyCLIProxyAPI release/version is pinned or verified by a host transcript fixture. |
| Gemini CLI | Writes a user `~/.gemini/GEMINI.md` pointer. CLI use is on demand. | No Gemini CLI transcript reader. Antigravity capture does not imply Gemini CLI capture. | MemoryCore is supported on Windows x64. Gemini CLI host release/version and pointer loading are unverified. |
| Claude Code | Writes `~/.claude/CLAUDE.md` pointer. CLI use is on demand. | Reads locally persisted JSONL under `~/.claude/projects` using the generic user/assistant JSONL reader and workspace path from the transcript header. | MemoryCore is supported on Windows x64. No Claude Code release/version is pinned or verified by a host transcript fixture. |
| Hermes Agent | Writes `~/.hermes/memories/MEMORY.md` pointer. CLI use is on demand. | Reads local JSONL under `~/.hermes/sessions` when its first record provides a configured workspace path; extracts user/assistant content. | MemoryCore is supported on Windows x64. No Hermes release/version is pinned or verified by a host transcript fixture. |
| Claude Desktop | Generates a pointer in `C:\MemoryCore\instructions\CLAUDE_DESKTOP.md`; the adapter records Claude Desktop's MCP configuration path. The user can also invoke `mc` through a shell. | No Claude Desktop transcript reader. | MemoryCore is supported on Windows x64. Automatic pointer loading, MCP configuration and Claude Desktop release/version are unverified. |
| Kimi Code | Writes `~/.kimi/MEMORYCORE.md` pointer. CLI use is on demand. | No native transcript reader. | MemoryCore is supported on Windows x64. Kimi host release/version and pointer loading are unverified. |
| Grok Build | Writes `~/.grok/AGENTS.md` pointer. CLI use is on demand. | No native transcript reader. | MemoryCore is supported on Windows x64. Grok host release/version and pointer loading are unverified. |
| Devin CLI / Agent | Writes `~/.devin/AGENTS.md` pointer. CLI use is on demand. | No native transcript reader. | MemoryCore is supported on Windows x64. Devin host release/version and pointer loading are unverified. |
| Muse local harness | Writes `~/.muse/AGENTS.md` pointer. CLI use is on demand. | No native transcript reader. | MemoryCore is supported on Windows x64. Muse host release/version and pointer loading are unverified. |
| OpenCode | Writes `~/.config/opencode/AGENTS.md` pointer. CLI use is on demand. | No native transcript reader. | MemoryCore is supported on Windows x64. OpenCode host release/version and pointer loading are unverified. |
| Cursor | Writes `~/.cursor/rules/memorycore.mdc` pointer. CLI use is on demand. | No native transcript reader. | MemoryCore is supported on Windows x64. Cursor host release/version and rule loading are unverified. |
| Windsurf | Writes `~/.codeium/windsurf/memories/global_rules.md` pointer. CLI use is on demand. | No native transcript reader. | MemoryCore is supported on Windows x64. Windsurf host release/version and rule loading are unverified. |
| Aider | Writes `~/.aider/CONVENTIONS.md` pointer. CLI use is on demand. | No native transcript reader. | MemoryCore is supported on Windows x64. Aider host release/version and pointer loading are unverified. |
| Cline / Roo Code | Writes a rules pointer under `~/.cline/rules/` or `~/.roo/rules/`. CLI use is on demand. | No native transcript reader. | MemoryCore is supported on Windows x64. Cline/Roo host release/version and rule loading are unverified. |
| GitHub Copilot CLI / Agent | Writes `~/.copilot/copilot-instructions.md` pointer. CLI use is on demand. | No native transcript reader. | MemoryCore is supported on Windows x64. Copilot host release/version and instruction loading are unverified. |
| Universal / custom CLI agent | Writes `C:\MemoryCore\instructions\UNIVERSAL_AGENT.md` pointer. The caller can run `mc` directly where the executable is available. | No generic host transcript discovery. | MemoryCore is supported on Windows x64. No universal host behaviour or version is verified. |

The native capture readers currently cover only the four rows marked with a local transcript reader. The synthetic end-to-end transcript fixture exercises Codex only. Client registry entries and a host configuration path do not establish client-version support. No supported non-Windows MemoryCore release is verified.

The registry may list clients with a pointer, a direct capture path, a CLI input, or an optional MCP route. These are distinct capabilities. Check the exact host, version and capture source before relying on a client as covered.

MemoryCore doesn't manage a host's hidden context, platform retention, remote account data or settings outside the files and vaults it controls. A local capture event is a locally persisted record of selected visible content.

## Synthetic CLI examples

Run these commands only in a disposable synthetic project. Set `mcHome` to a temporary directory explicitly, and create `docs/decision.md` beneath your synthetic project before saving the record. Every command that changes data uses this same throwaway `--home`:

```powershell
$demo = Join-Path $env:TEMP ("memorycore-demo-" + [guid]::NewGuid().ToString('N'))
$mcHome = Join-Path $demo "home"
$demoProject = Join-Path $demo "project"
New-Item -ItemType Directory -Force (Join-Path $demoProject "docs") | Out-Null
Set-Content -LiteralPath (Join-Path $demoProject "docs/decision.md") -Value "Synthetic decision: use the south region." -Encoding utf8

# Initialise only the synthetic project and private temporary MemoryCore home.
mc --home $mcHome init $demoProject --apply

# Save a decision with a project-relative source file and its recorded hash.
$saved = mc --home $mcHome save --project $demoProject -s "Demo region decision" -m "The synthetic service uses the south region." -k region --source-file "docs/decision.md"
if ($LASTEXITCODE -ne 0 -or $saved -notmatch 'saved M:([a-f0-9]+)') { throw 'Save failed' }
$memoryId = $Matches[1]

# Inspect source freshness and see why a result matched.
mc --home $mcHome recall "south region" --project $demoProject --curated-only --explain
mc --home $mcHome browse --project $demoProject
mc --home $mcHome browse --project $demoProject --topic "region"
mc --home $mcHome inspect $memoryId --project $demoProject --show-source
mc --home $mcHome review --project $demoProject --json --check

# Exclude one synthetic chat, check the policy, then include its retained turns.
mc --home $mcHome chat-policy --project $demoProject --client codex --chat synthetic-chat --exclude
mc --home $mcHome chat-policy --project $demoProject --client codex --chat synthetic-chat
mc --home $mcHome chat-policy --project $demoProject --client codex --chat synthetic-chat --include
```

Supply the expected file digest with `--source-sha256` when a caller has an independently verified hash. Use `--source-event EVENT_ID` to bind an existing visible event instead. Use `--supersedes OLD_ID` to record a reviewed correction that replaces an active curated memory.

These examples are CLI contracts for local synthetic data. They do not delete retained transcript records, old backups or superseded memory history.

## Portable recovery

Create backups only when a user intends to migrate this machine. Use the documented environment-variable interface with a passphrase retrieved from a protected local source. Never put a real passphrase directly in a command, script, issue, fixture or repository.

New backups use the `MCPACK3\0` prefix, a fresh 16-byte salt, Argon2id and AES-256-GCM to encrypt and authenticate the complete gzip/tar payload, including the inner `memorycore-mcpack-v3` manifest. Detailed migration instructions are inside the archive. New backups do not write a plaintext `.MIGRATION_INSTRUCTIONS.md` sidecar.

Backup and restore enforce matching limits: a 2 GiB encrypted archive, 512 MiB total uncompressed content, 256 MiB per archive member and 50,000 members including the manifest. Export rejects an oversized member or bundle before writing the archive.

The restore reader also accepts the older `memorycore-mcpack-v2` format. It authenticates the vault-key envelope, but other archive members such as workstation configuration, instructions and the manifest are plaintext within the compressed tar, and older exports can have a plaintext sidecar. Treat those legacy archives and companion documents as sensitive plaintext. Import them only from a private staging location. Restoring any archive can overwrite settings or create local files, so inspect the dry-run report first.

Keep archive compatibility visible in the restore preview. Reject a wrong passphrase, incomplete or modified contents, unsupported migration inputs and path traversal before restoring files. Do not claim that model weights, host-account sign-ins or external services are available merely because their previous metadata was recorded.

For a planned migration, choose a private archive location and set `MEMORYCORE_MIGRATION_PASS` from a protected local source. Run `mc backup --out <private-archive-path>` on the source machine. On the destination, run `mc restore <private-archive-path>` to preview the archive format, counts and mappings. Supply `--remap "OLD=NEW"` when the workspace moved. Repeat the command with the same mappings and `--apply` to restore. Full workstation restores write the device-specific follow-up plan under `state/POST_RESTORE_PLAN.md` on the destination. Clear the passphrase environment variable after use. Keep the archive private.

## Runtime modes and token accounting

In pointer plus CLI mode, the agent reads the short Markdown instruction and starts `mc` when it needs context. This avoids declaring an MCP tool schema to the model on every turn. If an optional MCP connection is enabled, its schema and tool invocation use tokens. The CLI can still return a memory packet that consumes model context.

Recall output length is a formatting estimate, not an exact model-tokenizer count. Reported packet size, compressed database size, embedding dimensions and model billing are separate measures. A smaller packet alone does not establish that an answer is better or the complete workflow costs less.

## Validation and release evidence

**12 December 2026 — chat rollover source checkpoint.** `src/rollover.rs` implements the CLI, hooks and shared routing logic; `src/mcp.rs` exposes the optional tool action. `scripts/rollover.mjs` connects host callbacks. The Windows release-profile run passed 71 Rust tests, four Node adapter tests, formatting and Clippy with warnings denied. Tests used synthetic projects and simulated hosts. No production deployment, hook registration or live chat creation was performed. Next step for rollout: authorise deployment and test the selected host's pre-send, new-session and delivery behaviour with a disposable project.

Use a clean Windows release receipt and the synthetic tests for the binary being distributed. The parent repository's earlier synthetic results evaluate v1, not this release. For an isolated comparison, run `node v2/eval/pilot.mjs --validate-only` and then run the same pilot with `--mc` set to the absolute path of the built executable. Do not use a normal vault as an evaluation store. See [the evaluation protocol](eval/README.md) for corpus, scoring, runtime options and limitations.

For model-quality comparisons, test the answer produced after retrieval as well as retrieved candidates. Match the memory input, project isolation, agent, question, answer model and context budget. Keep resource search separate from cross-session memory extraction. Use disposable synthetic stores.
