# MemoryCore v2 synthetic retrieval pilot

This pilot follows the PRJ-014 OpenViking comparison plan. It contains six groups of six synthetic questions covering exact identifiers, paraphrases, temporal updates, conflicting sources, unanswerable questions, and cross-project distractors. The fixture excerpts and stable IDs are authored in `corpus.json`. No personal or production data are included.

Run from the v2 directory with Node.js and the installed MemoryCore binary:

```powershell
node .\eval\pilot.mjs --validate-only
node .\eval\pilot.mjs --report="$env:TEMP\openviking-memorycore-pilot-20261212.json"
```

The runner creates an isolated MemoryCore home and synthetic projects under `%TEMP%\memorycore-retrieval-eval-*`. It needs Node.js and a local `mc` executable. It makes no provider calls. Select the binary with `--mc=<absolute path>` or `MC_PATH`. The default is `C:\MemoryCore\bin\mc.exe` on Windows. To test the installed BGE embedding model explicitly, add `--models-from=C:\\MemoryCore`. The runner copies only the model and tokenizer into the temporary evaluation home and leaves the deployed files unchanged.

The source oracle checks that all 30 answerable sources and all six deliberate absences are present in the fixture. This is not model or agent accuracy. Seeded recall checks whether a known expected memory appears at rank one or in the first five results, and whether each unanswerable query returns nothing. It records cross-project leakage and sequential CLI timing. Each category has six questions, so per-category uncertainty is large. Timing includes CLI startup, vault open and query.

A separate six-question ingestion check writes synthetic JSONL records to the run's temporary source directory. It ingests those local synthetic files and checks whether expected content appears in captured-turn recall. It does not test native host capture, 24-hour consolidation or reviewed proposals. No answer model is called. The suite does not measure answer quality, source support, billed costs or released product performance.

The result JSON identifies the corpus and binary SHA-256 hashes. The temp home remains available for inspection and contains synthetic fixture data only. `--models-from=C:\MemoryCore` copies the installed local BGE model into that disposable home; it does not exercise another release binary by itself.

## Scoring an isolated OpenViking result

The runner never contacts OpenViking. The comparison uses a separate local synthetic-only OpenViking store. Never point it at a normal or production store. Both systems must index 60 records from the frozen payload: corpus fact text and keywords, neutral `Synthetic record NNN` subjects, and project scope as store/container assignment only. Do not index fixture IDs, question IDs, categories, or target/distractor labels. The payload SHA-256 is `ddcbdc4c7741f626cb8845b8755d59af4715696f04c1cb4fd31ea2cc0d40efb2`; the seed is `memorycore-openviking-synth-v1-seed-20261212`.

Save its ranked fixture IDs in this structure. Include one row for every question ID and candidate fixture IDs in rank order:

```json
{
  "corpusSha256": "95b3490753ca96fe6bac5236096ab48d2512de6b1d3849d6908bc3dedaa51d8f",
  "indexedPayloadSha256": "ddcbdc4c7741f626cb8845b8755d59af4715696f04c1cb4fd31ea2cc0d40efb2",
  "runMetadata": {
    "service": "local",
    "isolatedSyntheticStore": true,
    "externalModelCalls": 0,
    "newCredentials": 0,
    "commit": "OpenViking full commit SHA",
    "model": "configured local model name",
    "ingestion": "resource or memory import route"
  },
  "results": [
    { "questionId": "Q001", "fixtureIds": ["FX-exact_identifier-01"] }
  ]
}
```

The isolation and no-call fields are operator attestations. The scorer does not verify the running service. It rejects unknown fixture IDs, missing or duplicate questions, and mismatched corpus or indexed-payload hashes. The ranked `fixtureIds` list is expected to contain every returned result in rank order. The paired receipt reports top-1 expected outcome, answerable-only top-5 hit rate and MRR (30-query denominator), unanswerable false positives, cross-project leaks and paired top-1 wins/losses/ties.

Compare offline against a MemoryCore receipt:

```powershell
node .\eval\pilot.mjs --score-openviking-results="$env:TEMP\openviking-results.json" --memorycore-report="$env:TEMP\openviking-memorycore-pilot-20261212.json" --report="$env:TEMP\openviking-paired-score.json"
```

Scoring reports paired per-question wins, losses and ties. It makes no network or model calls and does not compare generated answer quality.

## Corpus design

Temporal questions keep an older and current record in the same scope. Conflict questions keep two source records for one fixture key. Cross-project questions place a conflicting value in another project. Unanswerable prompts have no matching corpus item. These are small deterministic retrieval checks, not a replacement for a larger task set or model-backed end-to-end comparison.
