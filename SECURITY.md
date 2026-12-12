# Security policy

I currently support this project as developmental, synthetic-only software. I do not recommend storing real personal information, credentials, payment details or private conversations in it.

## Reporting a vulnerability

Please use [GitHub private vulnerability reporting](https://github.com/ufo8mycow14/memorycore-ai-for-codex/security/advisories/new). I ask for affected versions, a minimal synthetic reproduction, expected behaviour and the security impact. Please do not put exploitable details or private payloads in a public issue.

I review reports as a community maintainer and cannot promise a fixed response or remediation deadline.

## Optional model conversion

I use `onnx==1.23.2` with `onnxruntime==1.29.0` for the reference MiniLM conversion. The former ONNX 1.19.1 pin was affected by dependency advisories. Before provisioning new models, rebuild older conversion environments from `scripts/model-build-requirements.txt`. Loading an already verified cache does not require the converter.

I verify the pinned public inputs before conversion and the output against `scripts/model-assets-lock.json` before publishing a cache. On 12 December 2026, the updated recipe reproduced the approved model byte for byte on Windows x64. Existing verified caches need no conversion. This check does not establish that untrusted models are safe to load.

## Important boundaries

- I require a trusted host to establish session and scope authority; the local pipe is not an authenticated public service.
- SQLCipher encryption is optional at build time and mandatory when a keyed configuration is selected. The reference SQLite workflow is plaintext.
- Encryption does not protect original source files, authorised output, every copy of process memory or historical backups.
- Secret screening and optional redaction are conservative controls, not proof that arbitrary content is safe to store.
- Retention and tombstones govern current memory state; logical deletion does not establish physical erasure from all backups.
- Repository protections reduce unauthorised changes. They cannot guarantee immunity from owner-account compromise or actions by an authorised administrator.

I keep security-related changes reviewable and test scope, freshness, lifecycle and restoration behaviour with synthetic fixtures.
