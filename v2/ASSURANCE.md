# MemoryCore 3.1 assurance matrix

## Boundaries and design

MemoryCore retrieves evidence for an existing local project. The main risk is acting on a stale claim or leaking it into a different scope. A manual page-by-page check is useful for investigation but easy to stop early in a build. A separate totals-only contract addresses that gap without copying record identifiers into a log. Requiring evidence is opt-in so existing unlinked memories keep their original behaviour.

One Rust executable owns the CLI, read-only report, optional stdio adapter and daemon. SQLite read transactions keep a review internally consistent; there is no HTTP listener, remote rendering service, sign-in page or JavaScript dependency for the user. The CLI renders terminal text, JSON or a standalone HTML document from the same source checks. Existing Python and broker experiments remain separate test targets, not installation prerequisites. The retrieval pilot is a synthetic comparison, not evidence of market leadership.

```mermaid
sequenceDiagram
    participant Caller as CLI caller
    participant Session as Review session
    participant Vault as Read-only SQLCipher vault
    participant Files as Project files
    Caller->>Session: Resolve registered root and brief policy
    Session->>Vault: Verify scope and begin snapshot
    loop Page or all pages for summary
        Session->>Vault: Ordered active IDs with one-row lookahead
        Session->>Vault: Evidence batch and linked event visibility
        Session->>Files: Check each distinct local locator in this page
        Session->>Session: Classify current, unlinked and needs review
    end
    Session->>Vault: End snapshot
    Session-->>Caller: Page, or totals without identifiers
```

## Defensive controls

Applicability review against [OWASP Top 10:2025](https://owasp.org/Top10/2025/). These are local control checks, not a penetration test or a security certification. No network endpoint, browser session, web cookies or server-side account system is in the native product.

| Category | Control and repeatable evidence | Boundary |
|---|---|---|
| A01 Access control | `home`, `mcp`, `brief` and CLI tests exercise project binding, stale registrations, explicit preferences, excluded chats and pointer-only output. | The current Windows user is trusted. |
| A02 Configuration | `home` validates storage components and rejects ambiguous scopes. `lib.rs` rejects unencrypted release builds. `crypto` exercises local key protection. | Debug fixtures can omit encryption. Never deploy them. |
| A03 Supply chain | Locked Cargo builds, vendored source hashes, pinned Python requirements, model asset checks and dependency advisory comparisons. | Recheck versions and notices at each release. A clean match list cannot rule out unknown defects. |
| A04 Cryptography | `crypto`, `vault` and `migrate` exercise DPAPI round trips, wrong key lengths, missing keys, encrypted snapshots, authenticated archive failure and rollback. | No production migration or raw key export is a release test. |
| A05 Injection | Bound SQL values, strict IDs, project-relative source handling, JSON-RPC frame tests and script-free reports with a restrictive content policy. | Report templates do not interpolate claims, filenames or paths. |
| A06 Design | Read-only review, explicit approval for proposals, digest checks, source freshness guards and separate compiled/pointer-only policies. | A matching file is not proof of truth. |
| A07 Authentication | Current-user key protection, private directory permissions and passphrase failure tests; no native login endpoint. | Another program running as the same user is not isolated by DPAPI. |
| A08 Integrity | Source hashes, model manifests, validated page cursors, capture checkpoint tests, archive authentication and source/binary receipts. | A hash receipt is not a third-party code signature. |
| A09 Logging and alerting | Daemon cycle counters, refresh outcome, non-zero review status and tests excluding private fields from output. | Local diagnostics only. There is no central alert service; treat detailed reports as private. |
| A10 Exceptional conditions | Oversize and invalid frame recovery, concurrent first open, WAL snapshots, partial capture rows, rollback and wrong-passphrase tests. | Stress checks are bounded and synthetic, not long-duration soak or power-failure testing. |

## Accessibility

The assessment covers the generated offline report, not the terminal emulator or unrelated host applications. The checklist covers [WCAG 2.2](https://www.w3.org/TR/WCAG22/) levels A, AA and AAA. **No conformance claim.** Human assessment with screen readers, speech input, physical touch, user-selected colour schemes and reading-level comprehension remains necessary. The report has no network loading state: a failed scan returns a CLI error rather than emitting a partial page.

| Criteria | Evidence, applicability and limits |
|---|---|
| 1.1.1 | The decorative mark is hidden from assistive technology. All information is text. |
| 1.2.1–1.2.9, 1.4.2, 1.4.7 | No audio, video or synchronised media. |
| 1.3.1–1.3.4, 1.3.6 | Document language, landmarks, headings, counts, native disclosures and source order remain stable when the grid collapses. No direction or colour alone conveys meaning. No orientation lock. |
| 1.3.5 | No personal data entry. |
| 1.4.1, 1.4.3, 1.4.6, 1.4.11 | Text labels accompany colour. Palette calculation across all four backgrounds: text at least 7.84:1, lines at least 4.06:1, focus at least 7.94:1. User-selected forced colours are separate. |
| 1.4.4, 1.4.8, 1.4.10, 1.4.12 | Relative sizes, left alignment, short lines, spaced paragraphs and wrapping commands. Check 320 CSS pixels, 200% text, increased spacing and forced colours. Font substitution and user-defined colours require human checks. |
| 1.4.5, 1.4.9, 1.4.13 | No images of text, tooltips or hover-only content. |
| 2.1.1–2.1.4 | Native Tab navigation, skip link, Enter and Space. No traps or custom character shortcuts. |
| 2.2.1–2.2.6, 2.3.1–2.3.3 | No time limits, moving content, flashes, automatic refresh, interruptions or authentication expiry. |
| 2.4.1–2.4.4, 2.4.6–2.4.13 | Page title, section headings, skip target, descriptive labels, source order and visible focus. No sticky overlays. Focus outline is 0.22rem with a gap. Check at zoom with real assistive technology. |
| 2.4.5, 3.2.3, 3.2.4, 3.2.6 | One standalone document, not a navigable collection of web pages. Consistent labels and command help across states. |
| 2.5.1–2.5.8 | No drag, motion, multipoint input or pointer-down actions. Native controls with visible labels and targets at least 44 CSS pixels in the tested layouts. Physical input-device checks remain open. |
| 3.1.1–3.1.6 | Australian English, expanded time zone, command explanations and plain descriptions. No foreign-language prose or pronunciation-dependent instructions. Technical terms and reading level need user evaluation. |
| 3.2.1, 3.2.2, 3.2.5 | Focus does not trigger a context change. Disclosures open only on explicit activation. |
| 3.3.1–3.3.9 | No forms, submission, authentication, destructive actions or repeated data entry. |
| 4.1.1–4.1.3 | 4.1.1 was removed in WCAG 2.2. Native names, headings and disclosure states; no asynchronous status messages. Confirm announcements manually. |

## Reproduction

After a locked build, run these from the repository root. Both scripts require an explicit binary and allocate their own synthetic project directories and homes in temporary storage. They do not run the daemon. The stress check uses only Node built-ins. The browser check uses a new headless Edge context, Playwright 1.62.1 and axe-core 4.14.1 from a disposable test dependency directory, not the shipped application.

```powershell
$binary = (Resolve-Path 'v2/target/release/mc.exe').Path
node v2/eval/stress.cjs $binary
$tools = Join-Path $env:TEMP ("mc-web-check-" + [guid]::NewGuid().ToString('N'))
npm install --prefix $tools --ignore-scripts --no-audit --no-fund playwright@1.62.1 axe-core@4.14.1
$env:NODE_PATH = Join-Path $tools 'node_modules'
node v2/eval/review.cjs $binary
```

The stress test requires exact ordered replies for 10,000 pings, all 36 concurrent-writer saves and correct scope visibility. The browser test exercises empty, current, paginated, changed and missing states at 320, 768 and 1280 pixels in light and dark themes, then forced colours with increased text and spacing. It prints incomplete automated rules separately. Use the [retrieval pilot](eval/README.md) for ranked retrieval, ingestion and absence checks. Do not use a real vault as a fixture.
