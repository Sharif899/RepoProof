"use strict";

const $ = (id) => document.getElementById(id);
const state = { results: {}, report: null, fingerprint: "" };

const samples = {
  trace: JSON.stringify({
    task: "Verify a repository claim",
    final_output: "Claim verified against the checked files.",
    steps: [
      { type: "plan", status: "ok", durationMs: 420, tokens: 180 },
      { type: "tool", tool: "search_repo", status: "ok", input: { query: "fingerprint" }, durationMs: 860, tokens: 240 },
      { type: "tool", tool: "read_file", status: "ok", input: { path: "src/report.js" }, durationMs: 510, tokens: 390 },
      { type: "tool", tool: "run_tests", status: "error", error: "One assertion failed", durationMs: 1900, tokens: 120 },
      { type: "tool", tool: "run_tests", status: "ok", input: { suite: "report" }, durationMs: 1750, tokens: 140 },
      { type: "final", status: "ok", durationMs: 300, tokens: 210 }
    ]
  }, null, 2),
  videoA: JSON.stringify([
    { start: 0, end: 4.2, label: "intro" },
    { start: 4.2, end: 9.5, label: "demo" },
    { start: 9.5, end: 14, label: "result" },
    { start: 14, end: 18, label: "closing" }
  ], null, 2),
  videoB: JSON.stringify([
    { start: 0.2, end: 4, label: "intro" },
    { start: 4, end: 9.8, label: "demo" },
    { start: 9.8, end: 13.6, label: "demo" },
    { start: 13.8, end: 18.1, label: "closing" }
  ], null, 2),
  patch: [
    "diff --git a/src/report.js b/src/report.js",
    "--- a/src/report.js",
    "+++ b/src/report.js",
    "@@ -10,6 +10,9 @@ function buildReport(input) {",
    "   const body = canonical(input);",
    "+  const fingerprint = digest(body);",
    "+  if (!fingerprint) throw new Error(\"digest failed\");",
    "   return { body };",
    "-  return null;",
    "diff --git a/test/report.test.js b/test/report.test.js",
    "--- a/test/report.test.js",
    "+++ b/test/report.test.js",
    "@@ -1,3 +1,6 @@",
    "+test(\"fingerprint is stable\", () => {",
    "+  assert.equal(buildReport({ a: 1 }).fingerprint.length, 64);",
    "+});"
  ].join("\n"),
  json: JSON.stringify({
    repository: "repoproof",
    checks: [
      { name: "trace", passed: true, score: 88 },
      { name: "video", passed: true, score: 0.74 }
    ],
    owner: { team: "evaluation", active: true },
    notes: null
  }, null, 2),
  sql: "SELECT id, title, score FROM evaluations WHERE repository = 'repoproof' ORDER BY created_at DESC LIMIT 25;"
};

function setStatus(message) {
  $("status").textContent = message;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderMetrics(containerId, metrics) {
  const box = $(containerId);
  box.replaceChildren();
  for (const [label, value] of metrics) {
    const card = document.createElement("div");
    card.className = "metric";
    const name = document.createElement("span");
    name.textContent = label;
    const amount = document.createElement("strong");
    amount.textContent = String(value);
    card.append(name, amount);
    box.append(card);
  }
}

function renderFindings(containerId, findings) {
  const list = $(containerId);
  list.replaceChildren();
  for (const finding of findings) {
    const item = document.createElement("li");
    item.className = finding.level || "";
    const level = document.createElement("strong");
    level.textContent = `${finding.level || "note"}: `;
    const text = document.createElement("span");
    text.textContent = finding.text;
    item.append(level, text);
    list.append(item);
  }
}

function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
}

async function sha256Hex(text) {
  if (window.crypto && window.crypto.subtle && window.TextEncoder) {
    const bytes = new TextEncoder().encode(text);
    const digest = await window.crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  }
  let hash = 0x811c9dc5;
  for (let index = 0; index < text.length; index += 1) {
    hash ^= text.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return `fnv1a_${hash.toString(16).padStart(8, "0")}`;
}

function percent(value) {
  return `${(value * 100).toFixed(1)}%`;
}

function round(value, places = 3) {
  const factor = 10 ** places;
  return Math.round(value * factor) / factor;
}

function updateSummary(latestScore) {
  const entries = Object.values(state.results);
  const findingCount = entries.reduce((sum, entry) => sum + entry.findings.length, 0);
  $("summaryChecks").textContent = String(entries.length);
  $("summaryFindings").textContent = String(findingCount);
  if (latestScore !== undefined) $("summaryScore").textContent = String(latestScore);
  const reportLabel = entries.length ? "Ready to build" : "Waiting";
  $("summaryState").textContent = reportLabel;
  $("reportState").textContent = reportLabel;
}

async function saveResult(name, input, metrics, findings, score) {
  state.results[name] = {
    checked_at: new Date().toISOString(),
    input_fingerprint: await sha256Hex(input),
    input_characters: input.length,
    score,
    metrics: Object.fromEntries(metrics),
    findings
  };
  state.report = null;
  state.fingerprint = "";
  $("fingerprint").textContent = "Not built yet";
  updateSummary(score);
}

function failCheck(prefix, scoreId, message) {
  $(scoreId).textContent = "Invalid";
  renderMetrics(`${prefix}Metrics`, [["Status", "Invalid input"]]);
  renderFindings(`${prefix}Findings`, [{ level: "bad", text: message }]);
  setStatus(message);
}

async function runTrace() {
  const input = $("traceInput").value.trim();
  if (!input) return failCheck("trace", "traceScore", "Paste trace JSON before scoring.");
  let data;
  try {
    data = JSON.parse(input);
  } catch (error) {
    return failCheck("trace", "traceScore", `JSON parse failed. ${error.message}`);
  }
  const steps = Array.isArray(data) ? data : (data.steps || data.actions || data.events || data.trace || []);
  if (!Array.isArray(steps)) return failCheck("trace", "traceScore", "The steps field must be an array.");

  const findings = [];
  const signatures = new Map();
  let failures = 0;
  let toolCalls = 0;
  let durationMs = 0;
  let tokens = 0;
  let repeated = 0;
  let missingStatus = 0;

  for (const step of steps) {
    const safeStep = step && typeof step === "object" ? step : {};
    const status = String(safeStep.status || safeStep.outcome || "").toLowerCase();
    const isFailure = ["error", "failed", "failure", "timeout"].includes(status) || Boolean(safeStep.error);
    if (isFailure) failures += 1;
    if (!status && !safeStep.error) missingStatus += 1;
    if (safeStep.tool || safeStep.type === "tool" || safeStep.type === "tool_call") toolCalls += 1;
    durationMs += Number(safeStep.durationMs || safeStep.duration_ms || safeStep.latencyMs || 0) || 0;
    tokens += Number(safeStep.tokens || safeStep.total_tokens || 0) || 0;
    const signature = canonical({
      type: safeStep.type || "",
      tool: safeStep.tool || "",
      input: safeStep.input || safeStep.arguments || safeStep.args || null
    });
    const seen = signatures.get(signature) || 0;
    if (seen > 0 && (safeStep.tool || safeStep.input || safeStep.arguments)) repeated += 1;
    signatures.set(signature, seen + 1);
  }

  const finalOutput = !Array.isArray(data) && (data.final_output || data.finalOutput || data.output || data.answer);
  const hasFinalStep = steps.some((step) => step && ["final", "answer", "complete"].includes(String(step.type || "").toLowerCase()));
  const successRate = steps.length ? (steps.length - failures) / steps.length : 0;
  let score = steps.length ? 100 : 0;
  score -= steps.length ? (failures / steps.length) * 45 : 0;
  score -= Math.min(24, repeated * 8);
  score -= Math.min(10, missingStatus * 2);
  if (steps.length && !finalOutput && !hasFinalStep) score -= 12;
  score = Math.max(0, Math.min(100, Math.round(score)));

  if (!steps.length) findings.push({ level: "bad", text: "No steps were found, so there is no execution evidence to score." });
  if (failures) findings.push({ level: "warn", text: `${failures} step${failures === 1 ? "" : "s"} reported an error or failed status.` });
  else if (steps.length) findings.push({ level: "good", text: "No failed steps were reported." });
  if (repeated) findings.push({ level: "warn", text: `${repeated} repeated action signature${repeated === 1 ? " was" : "s were"} detected. Review for loops or retries.` });
  if (missingStatus) findings.push({ level: "warn", text: `${missingStatus} step${missingStatus === 1 ? " has" : "s have"} no status field.` });
  if (finalOutput || hasFinalStep) findings.push({ level: "good", text: "A final output marker is present." });
  else if (steps.length) findings.push({ level: "warn", text: "No final output field or final step marker was found." });
  findings.push({ level: "note", text: "Score formula: 100 minus failure share weighted at 45, repeated actions at 8 each capped at 24, missing status at 2 each capped at 10, and 12 when final output evidence is absent." });

  const metrics = [
    ["Steps", steps.length],
    ["Tool calls", toolCalls],
    ["Failures", failures],
    ["Success rate", percent(successRate)],
    ["Repeated actions", repeated],
    ["Duration ms", durationMs],
    ["Tokens", tokens],
    ["Score", `${score} / 100`]
  ];
  $("traceScore").textContent = `${score} / 100`;
  renderMetrics("traceMetrics", metrics);
  renderFindings("traceFindings", findings);
  await saveResult("trace", input, metrics, findings, score);
  setStatus("Trace scoring complete.");
}

function parseSegments(input, label) {
  const data = JSON.parse(input);
  const rows = Array.isArray(data) ? data : (data.segments || data.annotations || []);
  if (!Array.isArray(rows)) throw new Error(`${label} must be an array or an object with a segments array.`);
  const valid = [];
  let invalid = 0;
  for (const row of rows) {
    const start = Number(row && row.start);
    const end = Number(row && row.end);
    const segmentLabel = String((row && row.label) || "").trim();
    if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start || !segmentLabel) invalid += 1;
    else valid.push({ start, end, label: segmentLabel });
  }
  return { valid, invalid, total: rows.length };
}

function temporalIou(first, second) {
  const intersection = Math.max(0, Math.min(first.end, second.end) - Math.max(first.start, second.start));
  const union = Math.max(first.end, second.end) - Math.min(first.start, second.start);
  return union > 0 ? intersection / union : 0;
}

async function runVideo() {
  const inputA = $("videoAInput").value.trim();
  const inputB = $("videoBInput").value.trim();
  if (!inputA || !inputB) return failCheck("video", "videoScore", "Paste both annotation sets before checking agreement.");
  let first;
  let second;
  try {
    first = parseSegments(inputA, "Annotator one input");
    second = parseSegments(inputB, "Annotator two input");
  } catch (error) {
    return failCheck("video", "videoScore", `Annotation parse failed. ${error.message}`);
  }

  const candidatePairs = [];
  first.valid.forEach((segmentA, indexA) => {
    second.valid.forEach((segmentB, indexB) => {
      const iou = temporalIou(segmentA, segmentB);
      if (iou > 0) candidatePairs.push({ indexA, indexB, iou, segmentA, segmentB });
    });
  });
  candidatePairs.sort((left, right) => right.iou - left.iou);
  const usedA = new Set();
  const usedB = new Set();
  const matches = [];
  for (const pair of candidatePairs) {
    if (usedA.has(pair.indexA) || usedB.has(pair.indexB)) continue;
    usedA.add(pair.indexA);
    usedB.add(pair.indexB);
    matches.push(pair);
  }

  const meanIou = matches.length ? matches.reduce((sum, pair) => sum + pair.iou, 0) / matches.length : 0;
  const labelMatches = matches.filter((pair) => pair.segmentA.label === pair.segmentB.label).length;
  const observed = matches.length ? labelMatches / matches.length : 0;
  const labels = [...new Set(matches.flatMap((pair) => [pair.segmentA.label, pair.segmentB.label]))];
  let expected = 0;
  for (const label of labels) {
    const shareA = matches.length ? matches.filter((pair) => pair.segmentA.label === label).length / matches.length : 0;
    const shareB = matches.length ? matches.filter((pair) => pair.segmentB.label === label).length / matches.length : 0;
    expected += shareA * shareB;
  }
  const kappa = matches.length ? (expected === 1 ? (observed === 1 ? 1 : 0) : (observed - expected) / (1 - expected)) : 0;
  const unmatched = (first.valid.length - usedA.size) + (second.valid.length - usedB.size);
  const invalid = first.invalid + second.invalid;

  const findings = [];
  if (invalid) findings.push({ level: "warn", text: `${invalid} invalid segment${invalid === 1 ? " was" : "s were"} ignored. Valid segments need numeric start and end values, end after start, and a label.` });
  if (!matches.length) findings.push({ level: "bad", text: "No overlapping segment pairs were found, so kappa has no matched label evidence." });
  else {
    findings.push({ level: kappa >= 0.6 ? "good" : kappa >= 0.4 ? "warn" : "bad", text: `Kappa is ${round(kappa)} across ${matches.length} matched pair${matches.length === 1 ? "" : "s"}. Values near 1 indicate stronger chance corrected agreement.` });
    findings.push({ level: meanIou >= 0.7 ? "good" : meanIou >= 0.45 ? "warn" : "bad", text: `Mean temporal overlap is ${round(meanIou)} intersection over union.` });
  }
  if (unmatched) findings.push({ level: "warn", text: `${unmatched} valid segment${unmatched === 1 ? " has" : "s have"} no overlapping partner.` });
  const disagreements = matches.filter((pair) => pair.segmentA.label !== pair.segmentB.label);
  for (const pair of disagreements.slice(0, 5)) {
    findings.push({ level: "warn", text: `Label mismatch near ${round(pair.segmentA.start, 2)} seconds: ${escapeHtml(pair.segmentA.label)} versus ${escapeHtml(pair.segmentB.label)}.` });
  }

  const metrics = [
    ["First segments", first.valid.length],
    ["Second segments", second.valid.length],
    ["Matched pairs", matches.length],
    ["Mean overlap", round(meanIou)],
    ["Label agreement", percent(observed)],
    ["Kappa", round(kappa)],
    ["Unmatched", unmatched],
    ["Invalid ignored", invalid]
  ];
  $("videoScore").textContent = round(kappa);
  renderMetrics("videoMetrics", metrics);
  renderFindings("videoFindings", findings);
  await saveResult("video", `${inputA}\n${inputB}`, metrics, findings, round(kappa));
  setStatus("Video annotation check complete.");
}

async function runPatch() {
  const input = $("patchInput").value;
  if (!input.trim()) return failCheck("patch", "patchScore", "Paste a unified diff before analysis.");
  const lines = input.split(/\r?\n/);
  const files = new Set();
  let hunks = 0;
  let added = 0;
  let removed = 0;
  let binary = 0;
  const risky = { todo: 0, secretShape: 0, debug: 0, unsafeRender: 0, dynamicEval: 0 };

  for (const line of lines) {
    if (line.startsWith("diff --git ")) {
      const parts = line.split(/\s+/);
      if (parts[3]) files.add(parts[3].replace(/^b\//, ""));
    } else if (line.startsWith("+++ b/")) {
      files.add(line.slice(6).trim());
    } else if (line.startsWith("@@")) {
      hunks += 1;
    } else if (line.startsWith("+") && !line.startsWith("+++")) {
      added += 1;
      const text = line.slice(1);
      if (/\b(TODO|FIXME|XXX)\b/i.test(text)) risky.todo += 1;
      if (/\b(password|secret|api[_]?key|access[_]?token)\b\s*[:=]/i.test(text)) risky.secretShape += 1;
      if (/\b(console\.log|debugger|print\()\b/.test(text)) risky.debug += 1;
      if (/\.innerHTML\s*=/.test(text)) risky.unsafeRender += 1;
      if (/\beval\s*\(/.test(text)) risky.dynamicEval += 1;
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      removed += 1;
    }
    if (/^Binary files .* differ$/i.test(line) || line.startsWith("GIT binary patch")) binary += 1;
  }

  const fileList = [...files];
  const testFiles = fileList.filter((file) => /(^|\/)(test|tests|spec|__tests__)(\/|$)|(\.test\.|\.spec\.|_test\.)/i.test(file));
  const churn = added + removed;
  const findings = [];
  if (!fileList.length) findings.push({ level: "bad", text: "No changed file headers were found. Confirm the input is a unified diff." });
  else findings.push({ level: "good", text: `${fileList.length} changed file${fileList.length === 1 ? "" : "s"} detected: ${fileList.slice(0, 6).map(escapeHtml).join(", ")}${fileList.length > 6 ? ", plus more" : ""}.` });
  if (testFiles.length) findings.push({ level: "good", text: `${testFiles.length} test file${testFiles.length === 1 ? "" : "s"} touched.` });
  else if (fileList.length) findings.push({ level: "warn", text: "No test file change was detected in this patch." });
  if (churn > 800) findings.push({ level: "warn", text: `Large churn detected at ${churn} changed lines. Split review by file or concern.` });
  if (binary) findings.push({ level: "warn", text: `${binary} binary change marker${binary === 1 ? "" : "s"} detected.` });
  if (risky.secretShape) findings.push({ level: "bad", text: `${risky.secretShape} added line${risky.secretShape === 1 ? "" : "s"} match a secret assignment shape. Values are not quoted here. Rotate and remove any real secret.` });
  if (risky.unsafeRender) findings.push({ level: "warn", text: `${risky.unsafeRender} added line${risky.unsafeRender === 1 ? "" : "s"} assign innerHTML. Confirm every value is escaped or use text nodes.` });
  if (risky.dynamicEval) findings.push({ level: "bad", text: `${risky.dynamicEval} added line${risky.dynamicEval === 1 ? "" : "s"} call eval. Review necessity and input control.` });
  if (risky.todo) findings.push({ level: "warn", text: `${risky.todo} added TODO style marker${risky.todo === 1 ? "" : "s"} found.` });
  if (risky.debug) findings.push({ level: "warn", text: `${risky.debug} added debug output line${risky.debug === 1 ? "" : "s"} found.` });

  const metrics = [
    ["Files", fileList.length],
    ["Hunks", hunks],
    ["Added lines", added],
    ["Removed lines", removed],
    ["Churn", churn],
    ["Test files", testFiles.length],
    ["Binary markers", binary],
    ["Risk flags", Object.values(risky).reduce((sum, value) => sum + value, 0)]
  ];
  $("patchScore").textContent = String(fileList.length);
  renderMetrics("patchMetrics", metrics);
  renderFindings("patchFindings", findings);
  await saveResult("patch", input, metrics, findings, fileList.length);
  setStatus("Patch analysis complete.");
}

function profileJson(value, depth = 0, profile = null) {
  const result = profile || { objects: 0, arrays: 0, keys: 0, strings: 0, numbers: 0, booleans: 0, nulls: 0, maxDepth: 0 };
  result.maxDepth = Math.max(result.maxDepth, depth);
  if (Array.isArray(value)) {
    result.arrays += 1;
    value.forEach((item) => profileJson(item, depth + 1, result));
  } else if (value && typeof value === "object") {
    result.objects += 1;
    result.keys += Object.keys(value).length;
    Object.values(value).forEach((item) => profileJson(item, depth + 1, result));
  } else if (typeof value === "string") result.strings += 1;
  else if (typeof value === "number") result.numbers += 1;
  else if (typeof value === "boolean") result.booleans += 1;
  else if (value === null) result.nulls += 1;
  return result;
}

async function runData() {
  const input = $("dataInput").value.trim();
  if (!input) return failCheck("data", "dataScore", "Paste SQL or JSON before running the check.");
  const mode = $("dataMode").value;
  const detected = mode === "auto" ? (/^[{[]/.test(input) ? "json" : "sql") : mode;
  const findings = [];
  let metrics;
  let verdict;

  if (detected === "json") {
    let parsed;
    try {
      parsed = JSON.parse(input);
    } catch (error) {
      return failCheck("data", "dataScore", `JSON parse failed. ${error.message}`);
    }
    const profile = profileJson(parsed);
    verdict = "Valid JSON";
    findings.push({ level: "good", text: "JSON parsed successfully with the platform parser." });
    if (profile.nulls) findings.push({ level: "note", text: `${profile.nulls} null value${profile.nulls === 1 ? "" : "s"} present. Confirm null is intentional for consumers.` });
    if (profile.maxDepth > 8) findings.push({ level: "warn", text: `Nesting depth reaches ${profile.maxDepth}. Deep payloads are harder to validate and review.` });
    metrics = [
      ["Type", "JSON"],
      ["Bytes", new Blob([input]).size],
      ["Objects", profile.objects],
      ["Arrays", profile.arrays],
      ["Keys", profile.keys],
      ["Strings", profile.strings],
      ["Numbers", profile.numbers],
      ["Max depth", profile.maxDepth]
    ];
  } else {
    const statements = input.split(";").map((part) => part.trim()).filter(Boolean);
    const verbs = statements.map((statement) => (statement.match(/^[a-z]+/i) || ["unknown"])[0].toUpperCase());
    const tables = new Set();
    for (const match of input.matchAll(/\b(?:FROM|JOIN|INTO|UPDATE)\s+([A-Za-z_][\w.]*)/gi)) tables.add(match[1]);
    const writeWithoutWhere = statements.filter((statement) => /^(UPDATE|DELETE)\b/i.test(statement) && !/\bWHERE\b/i.test(statement)).length;
    const destructive = verbs.filter((verb) => ["DROP", "TRUNCATE"].includes(verb)).length;
    const hasComment = /--|\/\*/.test(input);
    const selectStar = /\bSELECT\s+\*/i.test(input);
    const hasLimit = /\bLIMIT\b/i.test(input);
    const injectionShape = /\bOR\s+1\s*=\s*1\b|\bUNION\s+SELECT\b/i.test(input);

    if (writeWithoutWhere) findings.push({ level: "bad", text: `${writeWithoutWhere} UPDATE or DELETE statement${writeWithoutWhere === 1 ? " has" : "s have"} no WHERE clause.` });
    if (destructive) findings.push({ level: "bad", text: `${destructive} destructive statement${destructive === 1 ? "" : "s"} detected. Require explicit approval and a rollback plan.` });
    if (statements.length > 1) findings.push({ level: "warn", text: `${statements.length} statements detected. Stacked statements need a clear execution boundary.` });
    if (hasComment) findings.push({ level: "warn", text: "SQL comment markers detected. Confirm comments cannot hide trailing input." });
    if (injectionShape) findings.push({ level: "bad", text: "A common injection shape was detected. Use bound parameters and review the source of this query." });
    if (selectStar) findings.push({ level: "warn", text: "SELECT star detected. Name required columns for stable contracts." });
    if (verbs.includes("SELECT") && !hasLimit) findings.push({ level: "note", text: "No LIMIT clause detected on the SELECT input. Confirm result size is bounded elsewhere." });
    if (!findings.length) findings.push({ level: "good", text: "No static SQL risk pattern was detected. This check does not execute or prove query correctness." });
    verdict = findings.some((finding) => finding.level === "bad") ? "Risk" : findings.some((finding) => finding.level === "warn") ? "Review" : "Ready";
    metrics = [
      ["Type", "SQL"],
      ["Statements", statements.length],
      ["Verbs", verbs.join(", ") || "None"],
      ["Tables", tables.size],
      ["Writes without filter", writeWithoutWhere],
      ["Destructive", destructive],
      ["Has LIMIT", hasLimit ? "Yes" : "No"],
      ["Verdict", verdict]
    ];
  }

  $("dataScore").textContent = verdict;
  renderMetrics("dataMetrics", metrics);
  renderFindings("dataFindings", findings);
  await saveResult("data", input, metrics, findings, verdict);
  setStatus(`${detected.toUpperCase()} check complete.`);
}

async function buildReport() {
  const entries = Object.entries(state.results);
  if (!entries.length) {
    setStatus("Run at least one check before building the report.");
    return null;
  }
  const body = {
    product: "RepoProof",
    version: 1,
    generated_at: new Date().toISOString(),
    checks: Object.fromEntries(entries),
    method: {
      processing: "local browser only",
      rendering: "escaped text nodes",
      fingerprint: "SHA 256 of canonical report body"
    }
  };
  state.fingerprint = await sha256Hex(canonical(body));
  state.report = { ...body, fingerprint: state.fingerprint };
  $("reportOutput").value = JSON.stringify(state.report, null, 2);
  $("fingerprint").textContent = state.fingerprint;
  $("reportState").textContent = "Built";
  $("summaryState").textContent = "Built";
  setStatus("Report built. Fingerprint is ready to copy or download with the report.");
  return state.report;
}

async function downloadReport() {
  const report = state.report || await buildReport();
  if (!report) return;
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "repoproof_report.json";
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
  setStatus("Report download started.");
}

async function copyFingerprint() {
  if (!state.fingerprint) await buildReport();
  if (!state.fingerprint) return;
  try {
    await navigator.clipboard.writeText(state.fingerprint);
    setStatus("Fingerprint copied.");
  } catch (error) {
    setStatus("Clipboard access was blocked. Select the fingerprint text and copy it manually.");
  }
}

function clearFields(ids) {
  ids.forEach((id) => { $(id).value = ""; });
}

function loadAllSamples() {
  $("traceInput").value = samples.trace;
  $("videoAInput").value = samples.videoA;
  $("videoBInput").value = samples.videoB;
  $("patchInput").value = samples.patch;
  $("dataMode").value = "json";
  $("dataInput").value = samples.json;
  setStatus("Sample cases loaded. Run each check or build after running the checks you need.");
}

function resetAll() {
  clearFields(["traceInput", "videoAInput", "videoBInput", "patchInput", "dataInput", "reportOutput"]);
  state.results = {};
  state.report = null;
  state.fingerprint = "";
  for (const id of ["traceScore", "videoScore", "patchScore", "dataScore"]) $(id).textContent = "Not run";
  for (const id of ["traceMetrics", "videoMetrics", "patchMetrics", "dataMetrics"]) $(id).replaceChildren();
  for (const id of ["traceFindings", "videoFindings", "patchFindings", "dataFindings"]) $(id).replaceChildren();
  $("summaryScore").textContent = "Not run";
  $("fingerprint").textContent = "Not built yet";
  updateSummary();
  setStatus("Session reset.");
}

$("runTrace").addEventListener("click", runTrace);
$("runVideo").addEventListener("click", runVideo);
$("runPatch").addEventListener("click", runPatch);
$("runData").addEventListener("click", runData);
$("sampleTrace").addEventListener("click", () => { $("traceInput").value = samples.trace; });
$("sampleVideo").addEventListener("click", () => { $("videoAInput").value = samples.videoA; $("videoBInput").value = samples.videoB; });
$("samplePatch").addEventListener("click", () => { $("patchInput").value = samples.patch; });
$("sampleJson").addEventListener("click", () => { $("dataMode").value = "json"; $("dataInput").value = samples.json; });
$("sampleSql").addEventListener("click", () => { $("dataMode").value = "sql"; $("dataInput").value = samples.sql; });
$("clearTrace").addEventListener("click", () => clearFields(["traceInput"]));
$("clearVideo").addEventListener("click", () => clearFields(["videoAInput", "videoBInput"]));
$("clearPatch").addEventListener("click", () => clearFields(["patchInput"]));
$("clearData").addEventListener("click", () => clearFields(["dataInput"]));
$("loadAllSamples").addEventListener("click", loadAllSamples);
$("buildReport").addEventListener("click", buildReport);
$("downloadReport").addEventListener("click", downloadReport);
$("copyFingerprint").addEventListener("click", copyFingerprint);
$("resetAll").addEventListener("click", resetAll);
updateSummary();
