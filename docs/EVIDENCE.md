# Evidence Notes

MemoryCore AI is showing promising early results in small Codex project trials, but the current evidence should be treated carefully and kept separate from billing-grade claims.

## Historical Paired Trial (September 2026 — Baseline-Drift & Prompt-Cache Caveats)

Two paired same-model (`gpt-5.5` / `medium` reasoning) token-count snapshots were recorded from an early local beta trial (raw rollout files are not published in this repository):

| Comparison | Input tokens | Cached input | Uncached input | Output tokens | Reasoning output | Total tokens |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Same-day snapshot (13 Sep 2026)** | 127,417 → 85,849 (**−32.62%**) | 126,336 → 84,352 (**−33.23%**) | 1,081 → 1,497 (**+38.48%**) | 340 → 2,049 (**+502.65%**) | 179 → 468 (**+161.45%**) | 127,757 → 87,898 (**−31.20%**) |
| **Later automated snapshot (15 Sep 2026 baseline vs 13 Sep 2026 fresh run)** | 139,926 → 85,849 (**−38.65%**) | — | — | 446 → 2,049 | — | 140,372 → 87,898 (**−37.38%**) |

Important caveats that earlier drafts omitted:

- **Baseline-date drift:** The later 38.65% / 37.38% figures paired a grown 15 September baseline thread against the frozen 13 September fresh-task comparison run. They should **not** be treated as a strict same-window paired measurement.
- **High provider prompt caching:** The inspected baseline already showed approximately **99.07% cached input** (1,302 uncached input tokens on the 15 September snapshot). Raw context-size reductions therefore overstate practical billing impact.
- **Increased generation/tooling overhead:** In the fresh-task arm, uncached input, output, and reasoning output all increased (+38.48%, +502.65%, and +161.45% respectively on the 13 September pair), partly reflecting authorised validation/tooling overhead during the comparison task.
- **Not billing-grade proof:** Counters are client-observed token-count events, not provider invoices. Full workflow costs depend on task shape, cache TTL/write multipliers, model, reasoning effort, and recall quality.

The previously embedded screenshot image was removed from this public repository because it displayed a personal first name and a local profile path/name.

## Reproducible Local Cache Benchmark

For reproducible, synthetic-only in-repository measurements, run [`scripts/benchmark_cache.py`](../scripts/benchmark_cache.py). See [evaluation](EVALUATION.md) for how paired benchmarks should be structured without baseline drift or omitted caveats.
