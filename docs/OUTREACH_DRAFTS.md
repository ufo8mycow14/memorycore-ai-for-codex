# Outreach Drafts

Repository: https://github.com/ufo8mycow14/memorycore-ai-for-codex

Evidence note: https://github.com/ufo8mycow14/memorycore-ai-for-codex/blob/main/docs/EVIDENCE.md

> **Honesty note:** These drafts deliberately avoid universal percentage-saving headlines. Early beta token-count comparisons involved high provider prompt caching (~99.07%), baseline-date drift in the later automated snapshot, and higher output/reasoning/uncached tokens in the fresh-task arm. Link readers directly to [docs/EVIDENCE.md](EVIDENCE.md) rather than quoting headline reductions out of context.

## Short Reddit / Forum Post

Title: MemoryCore AI for Codex: local source-checked MCP memory (working dev build)

If you use Codex for longer-running projects, you probably hit the same friction: decisions get buried, long chats accumulate stale context, and agents redo work they already resolved.

MemoryCore AI is a local persistent memory layer for Codex through stdio MCP. Instead of replaying whole histories into a new task, it keeps reviewed facts compact, structured, and source-checked, then returns a token-budgeted packet for the current question.

Early single-trial beta observations were mixed and interesting:

- In one 13 September 2026 same-model (`gpt-5.5` / `medium`) pair, total tokens moved from 127,757 to 87,898 (−31.20%), and input from 127,417 to 85,849 (−32.62%).
- However, uncached input rose +38.48%, output rose +502.65%, reasoning output rose +161.45%, and provider prompt caching was already ~99.07% on the baseline — so raw context-size cuts do **not** equal billed-cost savings. Full caveats are in `docs/EVIDENCE.md`.

Current features in the synthetic-only dev build include: local stdio MCP exposing one compact `memory` tool, SQLite/SQLCipher vault, Rust/Tokio broker, Python semantic host, local ONNX embeddings/reranking, TurboVec four-bit vector search, source hashes, freshness checks, scoped memory, reviewed corrections, archive/delete controls, and a payload-free Windows tray companion.

I’m looking for:

- developers interested in MCP, Rust, Python, retrieval evaluation, security, or cross-platform testing,
- Codex users willing to test synthetic workflows and report where retrieval or setup needs improvement.

Repo: https://github.com/ufo8mycow14/memorycore-ai-for-codex

Evidence & caveats: https://github.com/ufo8mycow14/memorycore-ai-for-codex/blob/main/docs/EVIDENCE.md

## More Technical Post

Title: MemoryCore AI for Codex: local Rust + SQLCipher + TurboVec MCP memory (synthetic dev build)

I’m looking for testers and contributors for MemoryCore AI for Codex:

https://github.com/ufo8mycow14/memorycore-ai-for-codex

The project stores reviewed, source-checked facts locally and returns compact, token-budgeted packets over stdio MCP so Codex can recover prior decisions without replaying full transcripts.

Current architecture:

- local stdio MCP adapter exposing a compact `memory` tool,
- Rust/Tokio broker with bounded reader/writer workers,
- SQLite/SQLCipher vault,
- local ONNX embeddings and reranking,
- TurboVec four-bit vector indexing,
- source hashes and freshness checks,
- reviewed corrections, expiry, archive/unarchive, and tombstones,
- token-budgeted recall packets preserving provenance and qualifications,
- reproducible local packet-cache benchmark (`scripts/benchmark_cache.py`).

I’m being upfront about boundaries: this public build is limited to **synthetic data**, has no universal percentage-saving claim, and early beta token deltas came with ~99.07% provider prompt caching plus higher output/reasoning/uncached counts in the fresh-task arm (see `docs/EVIDENCE.md`). Cross-platform Linux/macOS validation, harder abstention/paraphrase benchmarks, and clean-machine setup feedback are the highest-value contributions.

## Brief Comment Reply

I’m building MemoryCore AI for Codex, a local MCP-backed memory layer aimed at reducing repeated context and keeping reviewed decisions source-checked. It’s currently a synthetic-only development build (Rust broker + SQLite/SQLCipher + TurboVec + local ONNX). Early single-trial numbers and their caveats (prompt caching, uncached/output increases) are documented transparently in `docs/EVIDENCE.md`.

Repo: https://github.com/ufo8mycow14/memorycore-ai-for-codex

## Suggested Places To Post

- `r/OpenAI`
- `r/ChatGPTCoding`
- `r/LocalLLaMA`, if framed around local memory/retrieval rather than Codex-only promotion
- GitHub Discussions or issues on related MCP/Codex tooling projects, only where self-promotion is allowed
- Hacker News `Show HN`, once the README and setup path are clean enough for first-time users
- OpenAI Developer Community, if Codex/MCP community posting is allowed under current forum rules

Before posting, check each community’s self-promotion rules and use a transparent title that says this is your project.
