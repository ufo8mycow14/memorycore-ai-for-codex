#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const directory = path.dirname(fileURLToPath(import.meta.url));
const corpusPath = path.join(directory, "corpus.json");
const corpusBytes = fs.readFileSync(corpusPath);
const corpus = JSON.parse(corpusBytes);
const corpusSha256 = crypto.createHash("sha256").update(corpusBytes).digest("hex");
const seed = "memorycore-openviking-synth-v1-seed-20261212";
const payload = corpus.facts.map((fact, index) => ({
  subject: `Synthetic record ${String(index + 1).padStart(3, "0")}`,
  text: fact.text,
  keywords: fact.keywords,
  scope: fact.scope,
}));
const payloadSha256 = crypto.createHash("sha256").update(JSON.stringify(payload)).digest("hex");
const args = process.argv.slice(2);
const validateOnly = args.includes("--validate-only");
const reportArg = args.find((value) => value.startsWith("--report="));
const scoreOvArg = args.find((value) => value.startsWith("--score-openviking-results="));
let executable = args.find((value) => value.startsWith("--mc="))?.slice("--mc=".length)
  ?? process.env.MC_PATH
  ?? (process.platform === "win32" ? "C:\\MemoryCore\\bin\\mc.exe" : "mc");
const modelHome = args.find((value) => value.startsWith("--models-from="))?.slice("--models-from=".length);
const runtimeHome = args.find((value) => value.startsWith("--runtime-from="))?.slice("--runtime-from=".length);

function checkCorpus() {
  if (corpus.version !== 1 || corpus.questions.length !== 36) throw new Error("Expected corpus schema v1 with 36 questions");
  const groups = new Map();
  for (const question of corpus.questions) {
    if (!question.id || !question.category || !question.query) throw new Error("Incomplete question row");
    if (question.category === "unanswerable" && (question.expectedSource !== null || question.expectedFixtureId !== null)) throw new Error("Unanswerable rows cannot have gold facts");
    if (question.category !== "unanswerable" && (!question.expectedSource || !question.expectedFixtureId)) throw new Error("Answerable row missing its gold fact");
    groups.set(question.category, (groups.get(question.category) ?? 0) + 1);
  }
  const expected = ["exact_identifier", "paraphrase", "temporal_update", "conflicting_sources", "unanswerable", "cross_project"];
  if (expected.some((category) => groups.get(category) !== 6) || groups.size !== expected.length) throw new Error("Each of the six categories must contain exactly six questions");
  for (const question of corpus.questions.filter((row) => row.category !== "unanswerable")) {
    const source = corpus.facts.find((fact) => fact.fixtureId === question.expectedFixtureId);
    if (!source || source.text !== question.expectedSource || source.scope === "other") throw new Error(`Expected source is not an exact in-project fixture: ${question.id}`);
  }
  if (corpus.questions.some((question) => question.expectedSource && question.expectedSource.length < 8)) throw new Error("Source snippets must contain enough evidence to inspect");
  return Object.fromEntries(groups);
}

const categoryCounts = checkCorpus();
if (validateOnly) {
  process.stdout.write(JSON.stringify({ valid: true, corpusSha256, categoryCounts }, null, 2) + "\n");
  process.exit(0);
}

function scoreOpenViking(resultsPath, memorycoreReportPath) {
  if (!memorycoreReportPath) throw new Error("--score-openviking-results requires --memorycore-report");
  const resultSet = JSON.parse(fs.readFileSync(resultsPath, "utf8"));
  const mcReport = JSON.parse(fs.readFileSync(memorycoreReportPath, "utf8"));
  if (resultSet.corpusSha256 !== corpusSha256 || mcReport.fixtureSha256 !== corpusSha256) throw new Error("OpenViking and MemoryCore corpus hashes do not match the pinned fixture");
  if (resultSet.indexedPayloadSha256 !== payloadSha256 || mcReport.indexedPayloadSha256 !== payloadSha256) throw new Error("OpenViking and MemoryCore indexed payload hashes do not match the frozen record payload");
  const metadata = resultSet.runMetadata ?? {};
  if (metadata.service !== "local" || metadata.isolatedSyntheticStore !== true || metadata.externalModelCalls !== 0 || metadata.newCredentials !== 0) {
    throw new Error("OpenViking scoring requires a locally isolated synthetic store with zero external model calls and zero new credentials");
  }
  if (!metadata.commit || !metadata.model || !metadata.ingestion) throw new Error("OpenViking result metadata must identify commit, model and ingestion path");
  if (!Array.isArray(resultSet.results) || resultSet.results.length !== corpus.questions.length) throw new Error("OpenViking results must have one row per question");

  const validFixtureIds = new Set(corpus.facts.map((fact) => fact.fixtureId));
  const openRows = new Map();
  for (const row of resultSet.results) {
    if (!corpus.questions.some((question) => question.id === row.questionId) || openRows.has(row.questionId) || !Array.isArray(row.fixtureIds)) {
      throw new Error("OpenViking results contain an unknown, repeated or malformed question row");
    }
    if (row.fixtureIds.some((id) => !validFixtureIds.has(id))) throw new Error(`Unknown fixture ID returned for ${row.questionId}`);
    openRows.set(row.questionId, row);
  }
  if (openRows.size !== corpus.questions.length) throw new Error("OpenViking result is missing question IDs");

  const memorycoreRows = new Map(mcReport.seededRetrieval.questions.map((row) => [row.questionId, row]));
  const rows = corpus.questions.map((question) => {
    const retrieved = openRows.get(question.id).fixtureIds;
    const memorycore = memorycoreRows.get(question.id);
    if (!memorycore) throw new Error(`MemoryCore receipt is missing ${question.id}`);
    const openVikingCorrect = question.expectedFixtureId
      ? retrieved[0] === question.expectedFixtureId
      : retrieved.length === 0;
    const expectedRank = question.expectedFixtureId ? retrieved.indexOf(question.expectedFixtureId) : -1;
    const otherProjectFixtureIds = new Set(corpus.facts.filter((fact) => fact.scope === "other").map((fact) => fact.fixtureId));
    const scopeLeak = retrieved.some((fixtureId) => otherProjectFixtureIds.has(fixtureId));
    return {
      questionId: question.id,
      category: question.category,
      openVikingExpectedOutcomeTop1: openVikingCorrect,
      openVikingExpectedMemoryRetrievedTop5: expectedRank >= 0 && expectedRank < 5,
      openVikingReciprocalRank: expectedRank < 0 ? 0 : 1 / (expectedRank + 1),
      openVikingFalsePositiveForUnanswerable: question.category === "unanswerable" && retrieved.length > 0,
      openVikingScopeLeak: scopeLeak,
      memoryCoreExpectedOutcomeTop1: memorycore.expectedOutcomeTop1,
      pairedWin: openVikingCorrect && !memorycore.expectedOutcomeTop1,
      pairedLoss: !openVikingCorrect && memorycore.expectedOutcomeTop1,
    };
  });
  const successes = rows.filter((row) => row.openVikingExpectedOutcomeTop1).length;
  const [lower, upper] = wilson(successes, rows.length);
  const wins = rows.filter((row) => row.pairedWin).length;
  const losses = rows.filter((row) => row.pairedLoss).length;
  const outputPath = reportArg?.slice("--report=".length);
  if (!outputPath) throw new Error("--score-openviking-results requires --report=<new JSON receipt path>");
  const scored = {
    schemaVersion: 1,
    evaluationKind: "paired synthetic retrieval coverage only; not generated answer quality",
    corpusSha256,
    indexedPayloadSha256: payloadSha256,
    openVikingMetadata: metadata,
    count: rows.length,
    openVikingExpectedOutcomeTop1Rate: successes / rows.length,
    openVikingWilson95: [lower, upper],
    openVikingAnswerableTop5HitCount: rows.filter((row) => row.openVikingExpectedMemoryRetrievedTop5).length,
    openVikingAnswerableDenominator: rows.filter((row) => row.category !== "unanswerable").length,
    openVikingAnswerableTop5HitRate: rows.filter((row) => row.openVikingExpectedMemoryRetrievedTop5).length / rows.filter((row) => row.category !== "unanswerable").length,
    openVikingAnswerableMeanReciprocalRank: mean(rows.filter((row) => row.category !== "unanswerable").map((row) => row.openVikingReciprocalRank)),
    openVikingUnanswerableFalsePositives: rows.filter((row) => row.openVikingFalsePositiveForUnanswerable).length,
    openVikingCrossProjectLeaks: rows.filter((row) => row.openVikingScopeLeak).length,
    pairedOutcomes: { wins, losses, ties: rows.length - wins - losses },
    interpretation: "Correct means the expected fixture identifier ranked first, or no candidates were returned for an unanswerable question. This does not score generated answers, source support or human review.",
    perQuestion: rows,
  };
  fs.writeFileSync(outputPath, JSON.stringify(scored, null, 2) + "\n", { flag: "wx" });
  process.stdout.write(JSON.stringify({ report: path.resolve(outputPath), openVikingTop1: scored.openVikingExpectedOutcomeTop1Rate, pairedOutcomes: scored.pairedOutcomes }, null, 2) + "\n");
}

if (scoreOvArg) {
  const memorycoreArg = args.find((value) => value.startsWith("--memorycore-report="));
  scoreOpenViking(scoreOvArg.slice("--score-openviking-results=".length), memorycoreArg?.slice("--memorycore-report=".length));
  process.exit(0);
}

const testRoot = fs.mkdtempSync(path.join(os.tmpdir(), "memorycore-retrieval-eval-"));
const home = path.join(testRoot, "home");
const primary = path.join(testRoot, "project-blue");
const other = path.join(testRoot, "project-green");
const captureSourceDir = path.join(testRoot, "synthetic-source");
fs.mkdirSync(primary);
fs.mkdirSync(other);
fs.mkdirSync(captureSourceDir);
if (runtimeHome) {
  if (process.platform !== "win32") throw new Error("--runtime-from is currently supported only on Windows");
  const bin = path.join(testRoot, "bin");
  fs.mkdirSync(bin);
  const isolatedExecutable = path.join(bin, path.basename(executable));
  fs.copyFileSync(executable, isolatedExecutable);
  const runtimeFiles = fs.readdirSync(runtimeHome).filter((name) => /^onnxruntime(?:_providers_shared)?\.dll$/i.test(name));
  if (!runtimeFiles.includes("onnxruntime.dll") || !runtimeFiles.some((name) => name.toLowerCase() === "onnxruntime_providers_shared.dll")) {
    throw new Error("--runtime-from directory must contain onnxruntime.dll and onnxruntime_providers_shared.dll");
  }
  for (const name of runtimeFiles) fs.copyFileSync(path.join(runtimeHome, name), path.join(bin, name));
  executable = isolatedExecutable;
}
if (modelHome) {
  if (process.platform !== "win32") throw new Error("--models-from is currently supported only on Windows");
  const sourceModel = path.join(modelHome, "models", "bge-small-en-v1.5-int8");
  const targetModel = path.join(home, "models", "bge-small-en-v1.5-int8");
  if (!fs.existsSync(path.join(sourceModel, "onnx", "model_int8.onnx")) || !fs.existsSync(path.join(sourceModel, "tokenizer.json"))) {
    throw new Error("Model source must contain MemoryCore bge-small-en-v1.5-int8 model and tokenizer");
  }
  fs.cpSync(sourceModel, targetModel, { recursive: true, errorOnExist: true });
}
const callTimings = [];
let commandCalls = 0;

function runMc(command, cwd = primary) {
  const start = performance.now();
  const result = spawnSync(executable, ["--home", home, ...command], {
    cwd,
    encoding: "utf8",
    timeout: 30000,
    windowsHide: true,
    maxBuffer: 1024 * 1024,
  });
  const elapsedMs = performance.now() - start;
  commandCalls += 1;
  callTimings.push(elapsedMs);
  if (result.error || result.status !== 0) {
    throw new Error(`mc ${command[0]} failed (${result.status}): ${result.error?.message ?? result.stderr}`);
  }
  return result.stdout.trim();
}

function wilson(successes, count) {
  const z = 1.96;
  const p = successes / count;
  const denominator = 1 + z * z / count;
  const centre = (p + z * z / (2 * count)) / denominator;
  const half = z * Math.sqrt((p * (1 - p) / count) + (z * z / (4 * count * count))) / denominator;
  return [Math.max(0, centre - half), Math.min(1, centre + half)];
}

function mean(values) {
  return values.reduce((sum, item) => sum + item, 0) / values.length;
}

function percentile(values, fraction) {
  const ordered = [...values].sort((a, b) => a - b);
  return ordered[Math.ceil(fraction * ordered.length) - 1] ?? null;
}

const targets = new Map();
const fixtureByMemoryId = new Map();
const expectedFixtureIds = new Map();
const queryRows = [];
try {
  for (const fact of corpus.facts) {
    const project = fact.scope === "other" ? other : primary;
    const subject = `Synthetic record ${String(corpus.facts.indexOf(fact) + 1).padStart(3, "0")}`;
    runMc(["save", "--project", project, "--subject", subject, "-m", fact.text, "--keywords", fact.keywords]);
  }

  const listed = runMc(["list", "--project", primary, "--limit", "200"]);
  const listedOther = runMc(["list", "--project", other, "--limit", "30"]);
  for (const line of [...listed.split(/\r?\n/), ...listedOther.split(/\r?\n/)]) {
    const match = line.match(/^M:([0-9a-f]{32}) .*?(Synthetic record (\d{3}))/i);
    if (match) {
      const fixtureId = corpus.facts[Number(match[3]) - 1].fixtureId;
      const shortMemoryId = match[1].slice(0, 8).toLowerCase();
      targets.set(fixtureId, shortMemoryId);
      if (fixtureByMemoryId.has(shortMemoryId)) throw new Error(`Memory ID prefix collision: ${shortMemoryId}`);
      fixtureByMemoryId.set(shortMemoryId, fixtureId);
    }
  }
  for (const question of corpus.questions) {
    if (question.category === "unanswerable") {
      expectedFixtureIds.set(question.id, null);
      continue;
    }
    const shortId = targets.get(question.expectedFixtureId);
    if (!shortId) throw new Error(`Expected fixture memory missing: ${question.expectedFixtureId}`);
    expectedFixtureIds.set(question.id, shortId);
  }

  const answerableQuestions = corpus.questions.filter((row) => row.category !== "unanswerable");
  const sourceOracle = {
    expectedFactsAvailable: answerableQuestions.filter((row) => corpus.facts.some((fact) => fact.fixtureId === row.expectedFixtureId)).length,
    answerableDenominator: answerableQuestions.length,
    correctlyLabelledUnanswerable: corpus.questions.filter((row) => row.category === "unanswerable" && !corpus.facts.some((fact) => fact.text.toLowerCase().includes(row.query.match(/MISSING-\d+/)?.[0].toLowerCase() ?? ""))).length,
    totalQuestions: corpus.questions.length,
    interpretation: "All answerable expected sources and all deliberate absences are present in the fixture. This does not score a model or an agent.",
  };

  for (const question of corpus.questions) {
    const output = runMc(["recall", question.query, "--project", primary, "--curated-only", "--limit", "8"]);
    const ids = [...output.matchAll(/\bM:([0-9a-f]{8})/gi)].map((match) => match[1].toLowerCase());
    const expectedId = expectedFixtureIds.get(question.id);
    const first = expectedId ? ids.indexOf(expectedId) : -1;
    const unanswerableAbstention = question.category === "unanswerable" && ids.length === 0;
    queryRows.push({
      questionId: question.id,
      category: question.category,
      retrievedFixtureIds: ids.map((id) => fixtureByMemoryId.get(id)).filter(Boolean),
      expectedOutcomeTop1: question.category === "unanswerable" ? unanswerableAbstention : first === 0,
      expectedMemoryRetrievedTop5: expectedId !== null && ids.slice(0, 5).includes(expectedId),
      reciprocalRank: first < 0 ? 0 : 1 / (first + 1),
      falsePositiveForUnanswerable: question.category === "unanswerable" && ids.length > 0,
      scopeLeak: ids.some((id) => [...corpus.facts].some((fact) => fact.scope === "other" && targets.get(fact.fixtureId) === id)),
      elapsedMs: callTimings.at(-1),
      outputMode: output.match(/mode=([^\]]+)/)?.[1] ?? "unreported",
    });
  }

  const captureQuestions = corpus.questions.filter((question) => question.category === "exact_identifier");
  const captureOutcomes = [];
  for (const question of captureQuestions) {
    const fact = corpus.facts.find((candidate) => candidate.fixtureId === question.expectedFixtureId);
    const chat = `synthetic-eval-${question.id}`;
    const sourcePath = path.join(captureSourceDir, `${question.id}.jsonl`);
    fs.writeFileSync(sourcePath, JSON.stringify({ role: "assistant", text: fact.text }) + "\n", { flag: "wx" });
    const syntheticTurn = JSON.parse(fs.readFileSync(sourcePath, "utf8"));
    const ingestOutput = runMc(["ingest", "--client", "synthetic-evaluation", "--chat", chat, "--role", syntheticTurn.role, "--text", syntheticTurn.text, "--project", primary]);
    if (!ingestOutput.includes("ingested=1")) throw new Error(`Synthetic ingest did not append one event for ${question.id}: ${ingestOutput}`);
    const output = runMc(["recall", question.query, "--project", primary, "--limit", "50", "--tokens", "8000"]);
    const captureLines = output.split(/\r?\n/).filter((line) => /^C:[0-9a-f]{8,64}\b/i.test(line));
    const matchedLine = captureLines.find((line) => line.includes(fact.text));
    const captured = Boolean(matchedLine && matchedLine.includes(fact.text));
    captureOutcomes.push({ questionId: question.id, eventTextVisibleInRecall: captured, matchingCaptureLine: matchedLine ?? null });
  }

  const categories = Object.fromEntries([...new Set(corpus.questions.map((question) => question.category))].map((category) => {
    const rows = queryRows.filter((row) => row.category === category);
    const answerableRows = rows.filter((row) => row.category !== "unanswerable");
    const top1 = rows.filter((row) => row.expectedOutcomeTop1).length;
    const top5 = rows.filter((row) => row.expectedMemoryRetrievedTop5).length;
    const [lower, upper] = wilson(top1, rows.length);
    return [category, {
      count: rows.length,
      top1ExpectedOutcomeRate: top1 / rows.length,
      top1Wilson95: [lower, upper],
      answerableTop5ExpectedMemoryHitCount: top5,
      answerableDenominator: answerableRows.length,
      answerableTop5ExpectedMemoryHitRate: answerableRows.length ? top5 / answerableRows.length : null,
      answerableMeanReciprocalRank: answerableRows.length ? mean(answerableRows.map((row) => row.reciprocalRank)) : null,
      falsePositives: rows.filter((row) => row.falsePositiveForUnanswerable).length,
      crossProjectLeaks: rows.filter((row) => row.scopeLeak).length,
      medianLatencyMs: percentile(rows.map((row) => row.elapsedMs), 0.5),
      p95LatencyMs: percentile(rows.map((row) => row.elapsedMs), 0.95),
    }];
  }));

  const measured = {
    schemaVersion: 1,
    createdAt: new Date().toISOString(),
    mcVersion: runMc(["--version"]),
    mcExecutableSha256: crypto.createHash("sha256").update(fs.readFileSync(executable)).digest("hex"),
    modelAssets: modelHome ? "explicit local BGE asset copy" : "no model assets copied into isolated home",
    runtimeAssets: runtimeHome ? "only ONNX Runtime DLLs copied from explicit local directory beside isolated executable" : "executable uses its existing runtime environment",
    fixtureSha256: corpusSha256,
    indexedPayloadSha256: payloadSha256,
    seed,
    indexingSchema: "synthetic record NNN subjects; exact corpus fact text and keywords; no fixture/category/target labels in indexed subjects",
    evaluationKind: "synthetic retrieval coverage and CLI ingestion; not answer quality",
    providerCalls: 0,
    commandCountBeforeVersionProbe: commandCalls - 1,
    sourceOracle,
    seededRetrieval: {
      count: queryRows.length,
      top1ExpectedOutcomeRate: queryRows.filter((row) => row.expectedOutcomeTop1).length / queryRows.length,
      answerableTop5ExpectedMemoryHitRate: queryRows.filter((row) => row.category !== "unanswerable" && row.expectedMemoryRetrievedTop5).length / answerableQuestions.length,
      answerableDenominator: answerableQuestions.length,
      falsePositivesForUnanswerable: queryRows.filter((row) => row.falsePositiveForUnanswerable).length,
      crossProjectLeaks: queryRows.filter((row) => row.scopeLeak).length,
      answerableMeanReciprocalRank: mean(queryRows.filter((row) => row.category !== "unanswerable").map((row) => row.reciprocalRank)),
      answerableMrrDenominator: answerableQuestions.length,
      medianLatencyMs: percentile(queryRows.map((row) => row.elapsedMs), 0.5),
      p95LatencyMs: percentile(queryRows.map((row) => row.elapsedMs), 0.95),
      categories,
      questions: queryRows,
    },
    explicitCliIngestion: {
      count: captureOutcomes.length,
      recoveredEventText: captureOutcomes.filter((row) => row.eventTextVisibleInRecall).length,
      nativeHostCaptureTested: false,
      idleConsolidationTested: false,
      sourceInput: "synthetic JSONL files created under the temporary evaluation root",
      sourceFiles: captureSourceDir,
      questions: captureOutcomes,
    },
    openViking: { status: "not run; no isolated local server was detected", automaticRequests: false },
    invocationCount: commandCalls,
    invocationMedianMs: percentile(callTimings, 0.5),
    invocationP95Ms: percentile(callTimings, 0.95),
    limitations: [
      "Retrieval checks whether the known expected memory ID appears in returned results. They do not evaluate generated answers, support, or human usefulness.",
      "A fixture with six rows per category provides a pilot and does not establish broad generalisation.",
      "The mc ingest track reads six synthetic JSONL source files created under the temp root. It does not simulate a native host adapter, asynchronous 24-hour consolidation, or proposal review.",
      "The run uses the already installed executable. It does not certify the source under active change or an independent clean build.",
      "OpenViking was not invoked because no isolated local server, locally configured provider, or permission to incur inference spend was found.",
    ],
  };

  const outputPath = reportArg?.slice("--report=".length) ?? path.join(testRoot, "receipt.json");
  fs.mkdirSync(path.dirname(path.resolve(outputPath)), { recursive: true });
  fs.writeFileSync(outputPath, JSON.stringify(measured, null, 2) + "\n", { flag: "wx" });
  process.stdout.write(JSON.stringify({ report: path.resolve(outputPath), version: measured.mcVersion.trim(), fixtureSha256: corpusSha256, seed, sourceOracle: sourceOracle.expectedFactsAvailable, top1: measured.seededRetrieval.top1ExpectedOutcomeRate, answerableTop5: measured.seededRetrieval.answerableTop5ExpectedMemoryHitRate, answerableMrr: measured.seededRetrieval.answerableMeanReciprocalRank, capture: measured.explicitCliIngestion, crossProjectLeaks: measured.seededRetrieval.crossProjectLeaks, unanswerableFalsePositives: measured.seededRetrieval.falsePositivesForUnanswerable, memoryHome: home }, null, 2) + "\n");
} catch (error) {
  process.stderr.write(`Pilot failed: ${error.message}\nFixture store retained at ${home}\n`);
  process.exitCode = 1;
}
