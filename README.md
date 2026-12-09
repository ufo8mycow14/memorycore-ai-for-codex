# MemoryCore Ai - For Codex

[![MemoryCore AI architecture for Codex: an assistant sends a question to MemoryCore, which uses local embedding and reranking models, a TurboVec four-bit vector index and a SQLite or SQLCipher vault to return compact context with relevant facts and provenance.](docs/assets/memorycore-architecture.png)](docs/ARCHITECTURE.md)

**Local persistent memory for Codex, Antigravity, Claude Code and other MCP AI clients. Relevant context. Less repeated work.**

[![Development](https://img.shields.io/badge/stage-working%20development%20build-orange)](#development-stage)
[![CI](https://github.com/ufo8mycow14/memorycore-ai-for-codex/actions/workflows/ci.yml/badge.svg)](https://github.com/ufo8mycow14/memorycore-ai-for-codex/actions/workflows/ci.yml)
[![Licence: Apache 2.0](https://img.shields.io/badge/licence-Apache%202.0-blue)](LICENSE)

I’m building **MemoryCore Ai - For Codex**, a **local persistent memory system for OpenAI Codex and other MCP-capable AI coding tools** (including Antigravity, Claude Code, Gemini CLI and OpenCode) using a **Model Context Protocol (MCP)** adapter. My goal is shared, project-scoped memory across AI sessions and less token wastage from repeatedly pasting history, rediscovering decisions and dragging irrelevant context between chats.

My aim is to remember the right information, retain its source and qualifications, and retrieve only what the current question needs. Memory is useful when it helps work continue accurately; a larger archive alone does not achieve that.

## Why persistent memory across AI coding tools?

I designed MemoryCore around longer-running software and research projects, where decisions, constraints and unfinished work need to remain useful across sessions and across different AI programs working on the same repository. Instead of relying on repeated conversation replay, I store reviewed facts with their sources and retrieve a compact, token-budgeted packet for the current question.

My approach combines **MCP memory adapters**, **local semantic search with TurboVec**, **source-checked local recall-packet caching**, source freshness checks and explicit retention controls. I keep raw storage compression and local cache latency strictly separate from **provider token savings**: the important result is less repeated context without losing the evidence needed to work accurately.

I maintain this as an independent project. Every capability table below separates what actually executes end-to-end in this repository from passive policy gates, standalone experiments and future roadmap work.

## Delayed memory consolidation: the 24-hour idle eligibility gate

This repository includes a **host-invoked delayed memory consolidation eligibility gate** (`background-propose` in `rust-broker/src/native/generation.rs` and `scripts/generation_quota.py`): when called by a trusted host, it requires a chat to be **inactive for at least 24 hours** before returning `eligible` for deterministic source-block extraction (`Decision:`, `Fact:`, `Procedure:`, `Requirement:`, etc.) into reviewable proposals. Accepted proposals then become durable memories.

This is a **passive eligibility gate**, not a background daemon or LLM chat extractor:

- It is invoked through the raw broker `background-propose` operation (not the MCP `memory` tool).
- The repository does **not** install an automatic chat-capture feed, background scheduler, live quota connector or LLM transcript summariser.
- Recall caches, staged material and durable memory each have separate lifetimes.

When a trusted host invokes the gate, the clock runs from the host-observed **last activity**, so returning to the chat moves the earliest eligible time forward (Monday 10:00 -> Tuesday 10:00; further activity Monday 18:00 -> Tuesday 18:00). Before returning `eligible`, the gate also requires:

- Memory generation enabled for the session and no active chat turn (`active=false`).
- Trusted chat and quota observations no older than **60 seconds**, with at least **25% remaining** in every supplied quota window.
- No disqualifying external context when that optional policy is enabled.

Existing memory recall and authorised manual saves do not wait 24 hours. I explain the separate staging-expiry and archive-retention clocks in [memory consolidation and retention](docs/MEMORY_RULES.md).

## Memory processing and retention rules

I separate memory formation, retrieval and retention so each operation has clear controls.

| Mechanism | What I implement |
| --- | --- |
| Delayed memory consolidation | A **24-hour idle window** before background extraction/proposals become eligible; acceptance remains a separate reviewed step |
| Quota protection | At least **25% remaining** in every applicable host-supplied window, with observations no older than **60 seconds** |
| Independent memory controls | Separate permission to use existing memories and generate new ones; reviewed forgetting remains available |
| External-context filtering | An optional exclusion from background proposals after tool/web context; ordinary recall is unaffected by this option |
| Evidence review | Source blocks become proposals, then digest-bound review/acceptance creates durable records |
| Source freshness | Source hashes and current versions are checked before evidence is used; mandatory rules remain in authoritative project files |
| Archive retention | Archived chat/project memory is retained for **365 days by default**, with earlier manual deletion or unarchive available |

I store durable memory in a **SQLite/SQLCipher vault**, with versioned corrections, **TurboVec semantic indexing**, compact token-budgeted packets and deletion tombstones. Cache reuse, staging expiry, background consolidation and archive retention are separate mechanisms.

The [memory consolidation and retention guide](docs/MEMORY_RULES.md) links the implementation and explains each clock and control. Bundled third-party code is credited in [third-party notices](THIRD_PARTY_NOTICES.md).

## Development stage

I have a working development implementation, with a Rust storage broker, a Python semantic host, a Python reference implementation and synthetic regression tests. The native broker is **0.5.0-dev** and the Python/reference interfaces are **0.10.0-dev**. These are separate component versions.

I’m inviting help with testing, portability, retrieval quality, documentation and integration. I currently limit this build to **synthetic data**. It is not a production release, a hosted service or a turnkey replacement for a client’s internal memory.

## What MemoryCore adds to a Codex workflow

| Capability | What the current implementation provides |
| --- | --- |
| Durable, scoped memory | SQLite-backed facts, decisions, procedures and continuity records; the native host binds configured sessions to scopes. |
| Economical recall | Token-budgeted packets, a compact `memory` tool catalogue, selective detail and whole-fact omission rather than silently cutting qualifications. |
| Source-aware retrieval | Source hashes, provenance, versioned corrections and freshness checks that exclude changed or unavailable bound evidence. |
| Semantic search | Local ONNX embeddings and reranking through the Python host, with native TurboVec indexing and disclosed lexical fallback. Model provisioning is explicit. |
| Evidence relationships | Reviewed support, dependency, applicability and contradiction links; bounded graph expansion when relationships matter. |
| Retention and deletion | Staging, expiry, archive/unarchive, review-bound deletion and tombstones. Native archive retention defaults to 365 days. |
| Exact preservation | Explicitly confirmed supported text formats, integrity checks and byte-range retrieval. |
| Native encryption | Optional SQLCipher build, host-supplied keys and independently keyed encrypted snapshots. Plain SQLite remains a separate synthetic fixture mode. |
| Continuity experiments | Selective checkpoints, route-cost planning and a durable handoff outbox. Automatic desktop message dispatch is not implemented. |
| Operational visibility | Payload-free MCP metrics, bounded queues, read/write admission and resource controls. |

I describe the boundaries and relevant source files in the [feature map](docs/FEATURES.md).

## How MemoryCore works with Codex

I use **Rust/Tokio** for the native broker, **SQLite/SQLCipher** for durable storage, **local ONNX models** for embeddings and reranking, and **TurboVec 1.0.0** for the four-bit vector search index. TurboVec remains a mandatory native dependency. It shortlists possible matches; current source, version and lifecycle checks decide which evidence is eligible to return.

I keep the technical details in linked guides with source references:

- [Architecture and component diagram](docs/ARCHITECTURE.md): how a fact moves from reviewed evidence to compact recall, and why I use both Rust and Python.
- [Retrieval, models and TurboVec](docs/RETRIEVAL.md): embeddings, quantisation, lexical/vector search, reranking, cache/index updates and graph expansion.
- [Storage and lifecycle](docs/STORAGE_AND_LIFECYCLE.md): record layout, compression, integrity, corrections, retention, encryption, deletion and recovery.
- [Interfaces and operations](docs/INTERFACES.md): session configuration, raw broker versus MCP requests, review actions, limits and monitoring.
- [Memory consolidation and retention](docs/MEMORY_RULES.md): the 24-hour idle window, quota checks, separate memory controls and retention clocks.
- [Windows tray companion](docs/WINDOWS_TRAY.md): payload-free Windows notification-area status, metrics, preferences and local launcher.
- [Model-aware caching strategy](docs/CACHING_STRATEGY.md): keeping provider prompt caching, MemoryCore recall-packet caching and context reduction distinct.

I distinguish compressed storage bytes, compact vector indexes and reduced prompt context. Each has a different cost and must be measured separately.

## Codex MCP integration

I provide a local stdio MCP adapter that exposes one compact `memory` tool to a configured Codex session. The host binds the session to its scope and source root, while the Rust broker checks memory operations. The Python host adds local embeddings and reranking; the monitored adapter records operational counts without storing recalled text in its metrics log.

For a development trial, I start with the [synthetic setup guide](docs/GETTING_STARTED.md), build the native broker, provision reviewed local models, and configure the adapter for a dedicated synthetic project. The [interface guide](docs/INTERFACES.md) shows the session boundary and distinguishes MCP requests from raw broker requests.

The repository includes `scripts/setup_local_rollout.py` for an explicit Windows Codex configuration workflow. I describe its changes in the setup guide before recommending its use. MCP access does not automatically import existing Codex conversations, replace Codex platform history or supply native chat lifecycle events.

## Codex memory, ChatGPT memory and MemoryCore

If you are researching **ChatGPT memory**, **Codex persistent memory**, **AI agent memory** or ways to reduce repeated context, I want the storage and integration boundaries to be clear. OpenAI documents ChatGPT web memory and local Codex memory as [separate stores with separate controls](https://learn.chatgpt.com/docs/customization/memories).

| Memory surface | Where I draw the boundary |
| --- | --- |
| ChatGPT web memory | OpenAI’s ChatGPT memory system and account/workspace controls; this repository does not manage it |
| Local Codex memory | Codex’s own local memory files and controls, as documented by OpenAI |
| MemoryCore for Codex | This project’s separately configured local vault and MCP retrieval interface |

I currently target **Codex through MCP**. I have not implemented a verified ChatGPT connector, automatic ChatGPT conversation import, or memory synchronisation between ChatGPT and Codex. The common goal is useful long-term context; the integration being developed here is explicit, scoped and source-checked.

## How I intend it to be used

I designed this for long-running Codex project work: preserving reviewed decisions between sessions, recalling relevant constraints, checking the evidence behind a remembered fact, and preparing continuity context without repeatedly replaying whole conversations.

For example, a project can retain a reviewed deployment decision and its source. A later session asks for the deployment region and receives a compact, scoped answer. If that source changes, the old fact is excluded until it is reviewed again.

I also want MemoryCore AI to be a useful workbench for comparing memory strategies fairly. Small tasks may be cheaper to handle by reading the source directly. Memory acquisition, review, retrieval and maintenance all have costs.

## Codex memory and token efficiency

I target four avoidable costs:

1. Replaying long histories to recover a few useful facts.
2. Sending repeated tool schemas and unnecessary detail.
3. Re-reading unchanged information or carrying unrelated task context.
4. Rework caused by stale, ambiguous or incomplete recall.

I count token reduction as useful only when the answer remains correct and the full workflow costs less. Shorter packets, compressed database bytes and quantised vectors do **not** by themselves prove lower provider usage or bills. I make no universal percentage-saving claim. My [evaluation guide](docs/EVALUATION.md) explains what a meaningful comparison needs to include.

### Reproducible local cache benchmark

![Local recall-packet cache benchmark results](docs/assets/cache-benchmark.svg)

`scripts/benchmark_cache.py` measures local `RecallPacketCache` behaviour against the real Rust broker, TurboVec 1.0.0 index, and local ONNX models (`bge-small-en-v1.5-int8` and `minilm-l6-range7`) on 40 source-bound synthetic records over 30 MCP recall runs:

| Metric | Measured result |
| --- | ---: |
| Workload | 40 source-bound records, 30 MCP recall runs |
| Uncached semantic recall (median / p95 / mean) | 45.58 ms / 116.71 ms / 52.00 ms |
| Cached hits with DB/WAL + SHA-256 source re-check (29 hits) | 9.89 ms / 12.08 ms / 10.09 ms |
| Median local latency speedup | 4.61x faster (-78.3% median) |
| Byte-identical recall output | Verified (`true` across all 30 runs) |
| Source-edit cache invalidation | Verified (`stale_rejections: 1` on file edit) |
| Cached payload footprint | 1,290 bytes (1 scope, 1 entry) |

Reproduce locally after building the native broker and provisioning the local models:

```sh
python -B -m scripts.benchmark_cache --binary <broker> --cache <model-cache> --records 40 --runs 30
```

These numbers measure local MemoryCore recall latency and cache correctness. They are **not** claims of billed model-provider token savings; direct provider token-saving comparisons require paired runs with matched tasks, models and reasoning profiles (see [evaluation guide](docs/EVALUATION.md) and [caching strategy](docs/CACHING_STRATEGY.md)).

## What it works with

| Surface | Current position |
| --- | --- |
| Python 3.12+ | Reference CLI, tests, semantic host and MCP adapters. |
| Rust | Native broker; Cargo lockfile included. Windows development has used Rust 1.98.0 and 1.100.1. |
| SQLite / SQLCipher | Local persistence; encryption requires the SQLCipher feature and explicit key configuration. |
| MCP over stdio | Dedicated, host-configured local adapter exposing one compact `memory` tool compatible with Codex, Antigravity, Claude Code and other stdio MCP clients. |
| OpenAI Codex, Antigravity & other AI clients | Standard stdio MCP integration sharing project-scoped local vaults. In this public synthetic build, automatic chat capture and control over client platform history are not included. |
| Graphify, GitNexus, Serena | Read-only `code_context` adapters wired into `MemoryHost` (when host-configured via `code_providers`) with contract tests; unconfigured sessions fail closed. |
| Continuity experiments | Standalone CLI/library modules (`scripts/session_routing.py`, `scripts/fresh_context.py`, `scripts/routing_cli.py`); not exposed as automatic MCP actions. |
| Windows | Primary development and local validation platform. Linux and macOS support need independent acceptance testing. |

I document setup choices and integration limits in [getting started](docs/GETTING_STARTED.md).

## Try the reference implementation

From a clone of this repository, with Python 3.12+:

```sh
git clone https://github.com/ufo8mycow14/memorycore-ai-for-codex.git
cd memorycore-ai-for-codex
python -m venv .venv
# Activate .venv using the command for your shell.
python -m pip install -r requirements-test.txt
python -B scripts/memorycore_ai.py capabilities
python -B -m unittest discover -s scripts -p "test*.py"
```

I keep the [complete synthetic CLI walkthrough](references/operations.md) executable by a regression test. Token-budgeted recall requires a supported tokenizer encoding; missing tokenizer support fails explicitly. Native and model-dependent tests skip when their capabilities are absent, so a reference-only run is not full-runtime validation.

## Help me improve it

I welcome focused pull requests, reproducible bugs, documentation improvements and careful evaluation. Good starting areas include Codex MCP setup, cross-platform validation, retrieval cases with negation or conflicting evidence, and complete token accounting for Codex workflows.

Please start with [contributing](CONTRIBUTING.md), the [development priorities](docs/ROADMAP.md), and my [security policy](SECURITY.md). I review changes through pull requests; contributing does not require write or administrator access to this repository.

## Licence

I release my original project code under [Apache 2.0](LICENSE). Vendored components retain their own licences; see [third-party notices](THIRD_PARTY_NOTICES.md). Model weights are downloaded separately and remain subject to their respective terms.
