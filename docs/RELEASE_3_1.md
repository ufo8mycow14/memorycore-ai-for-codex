# MemoryCore 3.1.0 · 12 December 2026

This is a compatible update to the 3.0 major release. The Windows Rust executable remains the production runtime. The Python reference implementation and older broker are tested separately and are not installed as services.

## Changes

- **feat(review):** `mc review --summary --json --check` checks every active record in one read transaction and emits counts only. Add `--require-links` to treat unlinked memories as failures. The paginated version 1 contract is unchanged.
- **perf(evidence):** page active records on an indexed key, fetch links in batches and check a visible captured event and its chat policy together. Reuse file hashes only within a page.
- **fix(privacy):** reject stale registration writes and brief publication. Wipe temporary Windows key buffers and validate unprotected key lengths at the operating-system boundary.
- **feat(report):** improve keyboard guidance, focus, contrast, disclosure labels, date wording, explanations and wrapping. The report stays offline and pointer-only projects cannot emit HTML.
- **fix(deps):** update the reference broker's SQLite, Tokio, Rustix and JSON dependencies, move the async example dependency out of the production graph, and replace Chrono with Jiff. Preserve UTC seconds, offsets and overflow checks. Update the Python model/test pins together, including FastEmbed for compatibility with Pillow 13.
- **test(host):** give the real embedding test a reproducible resource snapshot and a bounded cold-start window. It still runs inference and checks vector and reranker readiness. The separate CPU-pressure and admission tests remain enabled. Production budgets are unchanged.

## Verification

Windows x64, Rust 1.100.1 MSVC, Python 3.12.14. These are local results from synthetic fixtures, not hosted CI or production traffic. Counts below refer to different configurations of overlapping tests and must not be summed as unique cases.

| Check | Result |
|---|---|
| Native locked release | 61 unit and 6 CLI tests passed, none ignored. No release build, linker or Clippy warnings. Formatting passed. |
| Native debug | Same 67 passed with SQLCipher/ONNX and independently without default features. The encrypted debug link reports missing optional vendor OpenSSL debug symbols (LNK4099). Debug binaries are not deployed. |
| Published reference package | 401 Python tests, 56 Rust tests with the async example enabled and 57 Rust tests with all features passed. Default and encrypted builds succeeded. |
| Local compatibility checks | 498 Python tests passed without skips including local Windows adapters. Broker: 60 default, 61 all-feature tests passed. The standalone synthetic evaluation, async rollback, vector deletion and source I/O examples completed. |
| Vendored vector engine | 469 tests plus 5 documentation examples passed. Non-release warnings: redundant homepage metadata and two unused test helpers. |
| Concurrent use | 10,000 ordered MCP ping replies, 36 of 36 saves from six simultaneous writers across two projects. Correct counts and no cross-scope results in this fixture. |
| Encrypted reference capacity | 1,000 and 10,000 records verified. At 10,000, integrity verification took 6.65 seconds; four vector probes matched the oracle and the mutation check passed. Supplied 384-dimensional vectors and an explicit 512 MiB index budget; not an inference throughput estimate. |
| Storage compatibility | Created synthetic records through 2.1.0, 3.0.0 and 3.1.0. Each version could read all three records afterwards. No production export or restore. |
| Retrieval | Fallback and ONNX each returned 35/36 expected first outcomes, 30/30 answerable targets in the first five, 6/6 ingested turns and zero observed scope leaks or false positives on unanswerable questions. Q009 still ranked third in both modes. The frozen benchmark was not retuned. |
| Accessibility | Edge 158.0.4370.61 with axe-core 4.14.1: 48 checks, no flagged violations or incomplete automated rules. Reviewed light and dark layouts. See the [criterion matrix and manual limits](../v2/ASSURANCE.md). |

## Scope and security

The inventory covered the canonical checkout's tracked and non-ignored local sources, including the legacy fixtures, Rust and Python modules, vendored code, tests, manifests, workflows, documentation and image. The review combined line-oriented checks, parsers, SQL schema validation in memory, test execution and targeted manual review. Generated build trees, local environments, model stores, private vaults and unrelated histories were not source inputs. This does not establish manual inspection of every line or prove every path is defect-free.

The [defensive matrix](../v2/ASSURANCE.md) maps all ten OWASP 2025 categories to local checks and limitations. Crates.io OSV range comparison identified seven prior broker matches: `RUSTSEC-2026-0386`, `0459`, `0486`, `0543`, `0649`, `0650` and `0659`. The updated broker, native and vendor lockfiles (153, 163 and 26 entries) had no matches in the checked snapshot. Python release metadata identified advisories on the prior Certifi, Filelock, Pillow and urllib3 pins. No active matches remained across 35 exact Python pins in the checked PyPI responses. These checks do not cover future disclosures or every system library.

The separate default branch had 12 open ONNX alerts, four high, at verification time. The production branch already pins the optional converter to 1.23.2. This release neither changes the default branch nor dismisses alerts.

## Installation and rollback

The [build guide](../v2/README.md) produces a source manifest and local receipt. The tested Windows build had 110 allowlisted files. Local source fingerprint: `6c7c62bb4c450c82082b469b2c3848ad0f10756869b2924f0945c090d2bd53bf`. Executable SHA-256: `4ddadc0035aec94578fdb2e2dd3f0a8e7184d8108e2264f97ced0faa643a4a54`. These identify this build, not a guarantee of reproducible bytes on another toolchain or checkout.

Verify the old and new hashes and the existing daemon's executable, arguments and status. Replace only the application executable after a completed cycle, retain the previous binary for rollback and restart the same daemon at its existing interval. Confirm a fresh cycle, encryption, expected semantic mode and brief refresh before accepting the update. On failure return to the earlier verified binary and check a new cycle. Do not use the workstation migration command to update the application. Keep receipts, keys, vaults, migration packages, reports and private handoffs off GitHub.
