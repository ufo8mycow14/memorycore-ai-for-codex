# Model-Aware Caching Strategy

MemoryCore AI should optimise for correct work that costs less end to end. Prompt caching can help, but it only helps when the provider can reuse a stable rendered prefix and when usage counters prove the saving.

## Current OpenAI Constraints

OpenAI prompt caching reuses work for matching prompt prefixes. The rendered prefix includes instructions, tool definitions, developer messages and conversation history. A change in model, tools, structured output, reasoning effort, verbosity or context management can stop reuse after the first changed token.

For GPT-5.6 and later, OpenAI supports explicit cache breakpoints and `prompt_cache_options`. Earlier models use implicit caching. Usage can report `cached_tokens` and `cache_write_tokens`; both need to be tracked separately from ordinary input. Reasoning models also report reasoning tokens as part of output usage, and reasoning settings can affect caching and cost.

Sources checked on 2026-09-13:

- OpenAI prompt caching guide: https://developers.openai.com/api/docs/guides/prompt-caching
- OpenAI reasoning models guide: https://developers.openai.com/api/docs/guides/reasoning

## Design Principle

Do not make MemoryCore AI a second prompt cache. Make it a cache-aware context planner:

- keep stable, reusable material at the beginning of requests;
- put changing recall packets after stable breakpoints;
- use provider usage counters to measure actual cached input, cache writes, output and reasoning tokens;
- compare only like-for-like model profiles;
- never count byte compression, vector compression or local cache hits as provider-token savings.

## Prompt Shape

Use a three-zone request layout where the client supports it:

1. Stable foundation: system/developer policy, tool schemas, output contract and durable project rules.
2. Semi-stable project context: selected MemoryCore operating profile, source boundaries, retention policy and current tool catalogue digest.
3. Volatile task context: fresh recall packet, user request, source excerpts, latest tool results and working notes.

Cache breakpoints should sit after zones 1 and 2. Zone 3 should be as small and source-checked as possible, but it should not be placed before stable material.

## Model Profile

Every measured request should record:

- provider;
- exact model ID or model alias at the time of the call;
- reasoning effort;
- reasoning mode;
- reasoning context;
- text verbosity;
- tool catalogue digest;
- output schema digest;
- cache key and cache option mode when available;
- input, cached input, cache-write input, output and reasoning token counters.

Comparisons across different profiles should be labelled as migrations or tuning experiments, not direct savings claims.

## Supporting All Models and Reasoning Levels

Represent model support as a capability matrix rather than hard-coded assumptions:

- `cache_mode`: none, implicit, explicit, or unknown;
- `cache_ttl`: observed or documented value, not guessed;
- `reasoning_efforts`: supported values for that model;
- `reasoning_modes`: standard/pro/other supported modes;
- `reasoning_context`: current-turn/all-turns/unsupported;
- `usage_fields`: which counters the provider returns;
- `minimum_cacheable_length`: documented or unknown;
- `supports_breakpoints`: true, false or unknown.

Unknown fields must disable savings claims, not the whole run.

## Tray Stats Worth Showing

The tray can show a simple caching panel without exposing payloads:

- cache hit rate by model profile;
- cached input tokens, cache-write tokens and ordinary input tokens over the last hour/day;
- estimated weighted input cost where pricing is explicitly configured;
- reasoning tokens by effort level;
- cache misses grouped by likely cause: model change, tool/schema change, verbosity change, reasoning change, compacted context, short prefix or expired cache;
- top stable-prefix digests by reuse count, never raw prompt text;
- volatile packet size and omitted-memory counts;
- quality guardrail status for paired evaluations.

## Implementation Status vs Plan

Currently implemented in this repository:
- `scripts/lifecycle_usage.py`: tracks `cache_write_tokens` separately from ordinary and cached input counters in usage summaries.
- `scripts/memory_host.py` (`RecallPacketCache`): TTL- and size-bounded local recall-packet cache that re-checks DB/WAL disk fingerprints and bound source-file SHA-256 hashes on every hit.
- `scripts/monitored_native_mcp.py` and `scripts/windows_tray.py`: expose payload-free `packet_cache` telemetry alongside separate provider prompt-cache ratios.
- `scripts/benchmark_cache.py`: reproducible local latency and invalidation benchmark for `RecallPacketCache`.

Not yet implemented (design roadmap only):
1. Local JSON model capability registry (`cache_mode`, `supports_breakpoints`, `minimum_cacheable_length`).
2. Three-zone request-layout planner emitting stable-prefix, semi-stable and volatile section digests.
3. Direct OpenAI Responses API adapter capturing live provider usage counters.
4. Automated paired cold/warm/miss evaluation fixtures across model profiles and reasoning levels.
5. Digest-based provider cache-miss diagnostics.

## Non-Goals

- Do not persist raw private prompts solely to debug cache behaviour.
- Do not claim universal savings across models or reasoning levels.
- Do not auto-switch reasoning effort to chase cache hits when task quality needs a higher setting.
- Do not treat provider cache retention as durable memory.
