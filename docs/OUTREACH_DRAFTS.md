# Outreach Drafts

Repository: https://github.com/ufo8mycow14/memorycore-ai-for-codex

Evidence note: https://github.com/ufo8mycow14/memorycore-ai-for-codex/blob/main/docs/EVIDENCE.md

## Short Reddit / Forum Post

Title: MemoryCore Ai for Codex: stop wasting tokens, stop losing project memory

If you use Codex for serious project work, you probably know the pain: it forgets decisions, long chats get expensive, stale context gets dragged forward, and agents can repeat the same loops because the right project memory is not available in a clean way.

MemoryCore Ai is being built to solve that.

It is a local persistent memory layer for Codex through MCP. Instead of dragging a whole old chat or project history into every new task, it keeps durable project memory compact, structured and source-checked, then gives Codex the relevant decisions, facts, constraints and evidence for the current task.

The early beta evidence is strong. In one paired same-model and same-effort comparison:

- input tokens went from 139,926 to 85,849
- total tokens went from 140,372 to 87,898
- that is a 38.65% input-token reduction
- and a 37.38% total-token reduction

So this is not just “it feels better”. There is measured 30%+ token reduction in beta testing.

Current features include local stdio MCP for Codex, a compact `memory` tool, SQLite/SQLCipher vault, Rust broker, Python semantic host, local ONNX embeddings/reranking, TurboVec vector search, source hashes, freshness checks, scoped memory, reviewed corrections, archive/delete controls and token-budgeted recall packets.

I’m looking for people who use Codex on longer-running projects and are interested in:

- developers who want to collaborate on MCP, Rust, Python, retrieval, encryption, UI/UX, benchmarks and docs,
- Codex users/customers who want to try a better memory workflow and tell me what Codex keeps forgetting or wasting tokens on.

Repo: https://github.com/ufo8mycow14/memorycore-ai-for-codex

Evidence note and screenshot: https://github.com/ufo8mycow14/memorycore-ai-for-codex/blob/main/docs/EVIDENCE.md

## More Technical Post

Title: MemoryCore Ai for Codex: local persistent memory, less stale context and 30%+ measured token reduction

I’m looking for testers and contributors for MemoryCore Ai for Codex:

https://github.com/ufo8mycow14/memorycore-ai-for-codex

The project is a local persistent memory layer for Codex project work. It is designed to solve a problem a lot of Codex users hit: Codex loses durable project memory, repeats old decisions, drags stale context around, and burns tokens recovering things the project already knew.

MemoryCore Ai stores compact, structured, source-checked memory and returns only the relevant packet Codex needs for the current task.

Current shape:

- local stdio MCP adapter exposing a compact `memory` tool,
- Rust/Tokio broker,
- SQLite/SQLCipher vault,
- local ONNX embeddings and reranking,
- TurboVec four-bit vector indexing,
- source hashes and freshness checks,
- reviewed corrections, expiry, archive/unarchive and tombstones,
- token-budgeted recall packets that preserve provenance and qualifications.

The current measured beta evidence shows more than 30% token reduction. In one paired same-model/same-effort comparison, input tokens dropped from 139,926 to 85,849 and total tokens dropped from 140,372 to 87,898. That is 38.65% input reduction and 37.38% total-token reduction.

I’m still being honest about the boundary: this is a development build, provider caching matters, and testing is still synthetic or low-risk. But the early evidence shows the approach is solving the right problem.

I’m looking for developers who want to collaborate and Codex users/customers who want a memory system that stops repeating decisions, stops stale context drag and keeps project data compact.

## Brief Comment Reply

I’m building MemoryCore Ai for Codex, a local MCP-backed memory layer that solves a real Codex problem: forgotten decisions, stale context drag, repeated loops and token waste. Early paired Codex testing showed a 38.65% input-token reduction and 37.38% total-token reduction, and the design keeps project memory compact, structured and source-checked.

Repo: https://github.com/ufo8mycow14/memorycore-ai-for-codex

Evidence note: https://github.com/ufo8mycow14/memorycore-ai-for-codex/blob/main/docs/EVIDENCE.md

## Suggested Places To Post

- `r/OpenAI`
- `r/ChatGPTCoding`
- `r/LocalLLaMA`, if framed around local memory/retrieval rather than Codex-only promotion
- GitHub Discussions or issues on related MCP/Codex tooling projects, only where self-promotion is allowed
- Hacker News `Show HN`, once the README and setup path are clean enough for first-time users
- OpenAI Developer Community, if Codex/MCP community posting is allowed under current forum rules

Before posting, check each community’s self-promotion rules and use a transparent title that says this is your project.
