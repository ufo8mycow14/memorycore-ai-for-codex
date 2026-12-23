# MemoryCore 3.2.0 · 22 December 2026

The deployed Windows runtime is the native application under `v2`. The [operating guide](../v2/README.md) covers retrieval, monitoring and source review. This is an application update, not a workstation migration. No always-on MCP server, chat-routing hook or provider change is required.

## What changed

- A malformed bounded scan-order file is preserved before regenerating the cursor. Capture offsets in encrypted vaults are not reset. Writes flush before replacement. The daemon reports cycle completion, duration and repairs, and retries failed cycles twice before returning a persistent error.
- Exact lookup recognises three-part release numbers with or without a `v`. Small result limits retain the normal candidate pool. Recall defaults to an estimated 180 tokens for one source type or 320 for mixed results. Use `--tokens` for a wider packet and `--also` for related searches that can share one process. Prefer a known source file over recall for direct lookups.
- `mc metrics` returns aggregate counts, source health, timing, bytes and packet estimates. Its 30-date view is not a billing ledger. Direct file reads, launch overhead, preferences, work quality and subsequent model use are not observed. `mc review --summary --json` separates unlinked sources from changed ones. Review proposals before accepting; no automatic trust promotion.

## Local release checks

The allowlisted source snapshot contained 113 files. Source fingerprint `01233c18873418dacb3d5b1673d1f55280c494ebcbb8078da80e624d390f8a4f`; Windows executable SHA-256 `ccb694b7f309d85dba4f60e6cf49506c21801ea74b8d717ee18f60c70524df60`. These identify the tested local build, not a hosted release. Locked release build, 65 unit tests, 8 CLI tests, 4 opt-in rollover tests and Clippy with warnings denied passed. A fresh isolated encrypted home accepted records from 3.1 and 3.2, both readers saw both records, and 3.1 could read them after 3.2 recorded retrieval counters.

The [frozen pilot](../v2/eval/pilot.mjs) used a temporary home and local ONNX runtime. It produced 35/36 correct first outcomes, 30/30 answerable targets in the first five, 6/6 correct abstentions, 6/6 recovered ingested events and no observed cross-scope hits. Q009 remained third. Full expected text was present in all 30 answerable default and limit-three packets. This is a small synthetic development benchmark, not an answer-quality study.

| Observation | Comparison | 3.2 default or batch |
|---|---:|---:|
| 30 answerable CLI packets, `o200k_base`, stripped and newline-normalised | 10,613 tokens (3.1 default); 10,635 (3.2, `--tokens 500`) | 5,364 tokens |
| Six paraphrase queries, median total wall time across three repetitions | 5,499 ms in six processes | 1,037 ms in one process, identical packets |
| Individual pilot lookup, median / p95 | 930 / 991 ms (3.1) | 956 / 1,007 ms |

Single lookups did not get faster in this run. Packet estimates are not hard tokenizer limits. Output size varies slightly with generated IDs. Net model-token savings and task speed remain unmeasured without accepted, matched work. Do not infer attribution from elapsed time or aggregate client totals.

## Operations

The prior executable remains available as `mc-3.1.0.rollback` in the installed binary directory. Apply the [replacement and rollback checks](RELEASE_3_1.md#installation-and-rollback) to the exact authorised daemon and verify the expected hash, encryption, semantic mode, fresh status and brief refresh. Two fresh cycles were checked at installation. Keep the private receipts, aggregate monitor and vaults out of version control. The linked Improve Codex workflow owns the local aggregate dashboard, not a second conversation collector.
