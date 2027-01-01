// Runs scripts/auditor.mjs in a temp dir. Fetch is stubbed. No TSA endpoint is contacted.
// Run: node tests/audit-statement.test.mjs
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { gateVerdict } from "../scripts/audit-verdict-gate.mjs";
import { ZERO, canonicalize, sha256, sign } from "../scripts/lib.mjs";
import { runAuditor as sealAudit, isDirectRun } from "../scripts/auditor.mjs";

const repo = fileURLToPath(new URL("..", import.meta.url));
const auditorPath = path.join(repo, "scripts", "auditor.mjs");
const stubPath = path.join(repo, "tests", "fixtures", "refuse-network.mjs");
const nowMs = Date.now();
const NOW = new Date(nowMs).toISOString();
const iso = (offsetMs) => new Date(nowMs + offsetMs).toISOString();

function ed25519() {
  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" }).toString("base64");
  const pub = crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(12).toString("base64url");
  return { privateKey, pkcs8, pub };
}

const witness = ed25519();
const auditorKey = ed25519();
process.env.AUDITOR_ED25519_PKCS8 = auditorKey.pkcs8;
delete process.env.AUDITOR_NOW;

function statementAt(observed) {
  return {
    spec: "AZRT-ANCHOR-1.0",
    n: 1,
    prev_statement_hash: ZERO,
    observed_at: observed,
    heads: { chains: [], stores: {} },
  };
}

function signedRow(statement, { breakHash = false } = {}) {
  const text = canonicalize(statement);
  return {
    statement,
    statement_hash: breakHash ? "0".repeat(64) : sha256(text),
    public_key: witness.pub,
    sig: sign(witness.privateKey, text),
  };
}

function prepare(row) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "audit-run-"));
  fs.mkdirSync(path.join(dir, "keys"));
  fs.mkdirSync(path.join(dir, "anchors"));
  fs.mkdirSync(path.join(dir, "audits"));
  fs.writeFileSync(path.join(dir, "keys", "witness.pub"), witness.pub);
  fs.writeFileSync(path.join(dir, "keys", "auditor.pub"), auditorKey.pub);
  if (row) fs.writeFileSync(path.join(dir, "anchors", "log.jsonl"), JSON.stringify(row) + "\n");
  return dir;
}

const fetchImpl = async (url) => {
  throw new Error("refused network " + url);
};

function seal(dir, now) {
  return sealAudit({ cwd: dir, now, fetchImpl });
}

function runCli(dir, extraEnv = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--import", stubPath, auditorPath], {
      cwd: dir,
      env: { ...process.env, AUDITOR_ED25519_PKCS8: auditorKey.pkcs8, ...extraEnv },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    let err = "";
    child.stdout.on("data", (chunk) => { out += chunk; });
    child.stderr.on("data", (chunk) => { err += chunk; });
    child.on("close", (code) => {
      if (code !== 0) reject(new Error(`auditor exit ${code}\n${err}\n${out}`));
      else {
        const line = fs.readFileSync(path.join(dir, "audits", "log.jsonl"), "utf8").trim().split("\n").pop();
        resolve(JSON.parse(line).statement);
      }
    });
  });
}

let n = 0;
const t = async (fn) => { await fn(); n++; };

await t(async () => {
  const dir = prepare(signedRow(statementAt(iso(-60 * 1000))));
  const statement = await seal(dir, NOW);
  assert.equal(statement.verdict, "AUDIT-PASS");
  assert.equal(statement.witness_freshness.current_witness, true);
  assert.equal(statement.witness_freshness.alert, null);
  assert.equal(statement.witness_head.n, 1);
  assert.equal(statement.witness_entries, 1);
  assert.deepEqual(statement.findings, []);
  assert.equal(statement.audited_at, NOW);
  assert.equal(statement.witness_freshness.witness_age_ms, 60 * 1000);
});

await t(async () => {
  const dir = prepare(signedRow(statementAt(iso(-16 * 60 * 1000))));
  const statement = await seal(dir, NOW);
  assert.equal(statement.verdict, "AUDIT-DEGRADED");
  assert.equal(statement.witness_freshness.alert, "WITNESS-STALE");
  assert.equal(statement.witness_freshness.current_witness, false);
  assert.equal(statement.witness_head.n, 1);
  assert.equal(statement.witness_entries, 1);
  assert.deepEqual(statement.findings, []);
  assert.equal(statement.audited_at, NOW);
  assert.equal(gateVerdict(JSON.stringify({ statement })).ok, false);
  assert.match(gateVerdict(JSON.stringify({ statement })).message, /WITNESS-STALE/);
  assert.doesNotMatch(gateVerdict(JSON.stringify({ statement })).message, /no findings listed/);
});

await t(async () => {
  const dir = prepare(signedRow(statementAt(iso(121 * 1000))));
  const statement = await seal(dir, NOW);
  assert.equal(statement.verdict, "AUDIT-DEGRADED");
  assert.equal(statement.witness_freshness.alert, "WITNESS-STALE");
  assert.equal(statement.witness_freshness.current_witness, false);
  assert.ok(statement.witness_freshness.witness_age_ms < -120 * 1000);
  assert.equal(statement.witness_head.n, 1);
  assert.equal(statement.findings.length, 0);
  assert.equal(statement.audited_at, NOW);
});

await t(async () => {
  const dir = prepare(signedRow(statementAt(iso(-60 * 1000)), { breakHash: true }));
  const statement = await seal(dir, NOW);
  assert.equal(statement.verdict, "AUDIT-FAIL");
  assert.equal(statement.findings[0].code, "ANCHOR-MISMATCH");
  assert.equal(statement.witness_head.n, 1);
  assert.equal(statement.witness_entries, 1);
  assert.equal(statement.audited_at, NOW);
});

await t(async () => {
  const dir = prepare(null);
  const statement = await seal(dir, NOW);
  assert.equal(statement.verdict, "AUDIT-EMPTY");
  assert.equal(statement.witness_entries, 0);
  assert.equal(statement.witness_head, null);
  assert.deepEqual(statement.findings, []);
  assert.equal(statement.audited_at, NOW);
});

await t(async () => {
  const observed = iso(-16 * 60 * 1000);
  const dir = prepare(signedRow(statementAt(observed)));
  delete process.env.AUDITOR_NOW;
  const statement = await runCli(dir, { AUDITOR_NOW: observed });
  assert.notEqual(statement.verdict, "AUDIT-PASS");
  assert.equal(statement.verdict, "AUDIT-DEGRADED");
  assert.equal(statement.witness_freshness.alert, "WITNESS-STALE");
  assert.notEqual(statement.audited_at, observed);
});

const clockFiles = [
  "scripts/auditor.mjs",
  "scripts/witness.mjs",
  "scripts/tsa.mjs",
  "scripts/tsa-backfill.mjs",
  "scripts/witness-freshness.mjs",
  "scripts/audit-statement.mjs",
];
const clockEnv = /process\.env\.(?:AUDITOR_NOW|FAKE_TIME|SOURCE_DATE_EPOCH|[A-Z0-9_]*_NOW)\b|FAKE_TIME|SOURCE_DATE_EPOCH/;
await t(async () => {
  for (const file of clockFiles) {
    assert.doesNotMatch(fs.readFileSync(file, "utf8"), clockEnv, file);
  }
});

const sourcePath = auditorPath;
const original = fs.readFileSync(sourcePath, "utf8");
const mutants = [
  ["now: latest.statement.observed_at", "anchorCount: anchors.length,\n  now,", "anchorCount: anchors.length,\n  now: latest.statement.observed_at,", async () => {
    const dir = prepare(signedRow(statementAt(iso(-16 * 60 * 1000))));
    const statement = await runCli(dir);
    assert.notEqual(statement.verdict, "AUDIT-DEGRADED");
  }],
  ["latest: null", "  latest,\n", "  latest: null,\n", async () => {
    const dir = prepare(signedRow(statementAt(new Date(Date.now() - 60 * 1000).toISOString())));
    const statement = await runCli(dir);
    assert.notEqual(statement.verdict, "AUDIT-PASS");
  }],
  ["findings: []", "  findings,\n", "  findings: [],\n", async () => {
    const dir = prepare(signedRow(statementAt(new Date(Date.now() - 60 * 1000).toISOString()), { breakHash: true }));
    const statement = await runCli(dir);
    assert.notEqual(statement.verdict, "AUDIT-FAIL");
  }],
  ["anchorCount: 1", "anchorCount: anchors.length,", "anchorCount: 1,", async () => {
    const dir = prepare(null);
    const statement = await runCli(dir);
    assert.notEqual(statement.verdict, "AUDIT-EMPTY");
    assert.equal(statement.witness_entries, 1);
  }],
  ["fixed audited_at", "audited_at: sealed.audited_at,", "audited_at: \"2020-01-01T00:00:00.000Z\",", async () => {
    const dir = prepare(signedRow(statementAt(new Date(Date.now() - 60 * 1000).toISOString())));
    const statement = await runCli(dir);
    assert.equal(statement.audited_at, "2020-01-01T00:00:00.000Z");
  }],
  ["restore AUDITOR_NOW", "await runAuditor({ now: new Date().toISOString() });", "await runAuditor({ now: process.env.AUDITOR_NOW || new Date().toISOString() });", async () => {
    const observed = iso(-16 * 60 * 1000);
    const dir = prepare(signedRow(statementAt(observed)));
    const statement = await runCli(dir, { AUDITOR_NOW: observed });
    assert.equal(statement.verdict, "AUDIT-PASS");
  }],
];

for (const [label, from, to, check] of mutants) {
  await t(async () => {
    assert.ok(original.includes(from), label);
    fs.writeFileSync(sourcePath, original.replace(from, to));
    try {
      await check();
    } finally {
      fs.writeFileSync(sourcePath, original);
    }
  });
}

assert.equal(fs.readFileSync(sourcePath, "utf8"), original);
assert.equal(nowMs, Date.parse(NOW));


// ---- Follow-ups: symlink launch, audit clock, fetch/cwd restore, empty pin, mutants ----

const auditRows = (dir) => {
  const p = path.join(dir, "audits", "log.jsonl");
  return fs.existsSync(p) ? fs.readFileSync(p, "utf8").trim().split("\n").filter(Boolean).length : 0;
};

function spawnAuditor(dir, args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--import", stubPath, ...args], {
      cwd: dir,
      env: { ...process.env, AUDITOR_ED25519_PKCS8: auditorKey.pkcs8 },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let err = "";
    child.stderr.on("data", (c) => { err += c; });
    child.on("close", (code) => resolve({ code, err, rows: auditRows(dir) }));
  });
}

function chainRow() {
  return signedRow({ ...statementAt(iso(-60 * 1000)), heads: { chains: [{ c: "acts", seq: 1, h: "x" }], stores: {} } });
}

async function symlinkLaunchRows(link, label) {
  const dir = prepare(signedRow(statementAt(iso(-60 * 1000))));
  const r = await spawnAuditor(dir, [link]);
  assert.equal(r.code, 0, r.err);
  assert.equal(r.rows, 1, label + " must seal a receipt");
}

await t(async () => {
  const direct = prepare(signedRow(statementAt(iso(-60 * 1000))));
  const a = await spawnAuditor(direct, [auditorPath]);
  assert.equal(a.code, 0, a.err);
  assert.equal(a.rows, 1);
  const links = [
    [repo, path.join("scripts", "auditor.mjs"), "symlink in repo root"],
    [path.join(repo, "scripts"), "auditor.mjs", "symlink beside the script"],
  ];
  for (const [linkDir, target, label] of links) {
    const link = path.join(linkDir, ".audit-symlink-test-" + process.pid + ".mjs");
    fs.symlinkSync(target, link);
    try {
      await symlinkLaunchRows(link, label);
    } finally {
      fs.rmSync(link, { force: true });
    }
  }
  const dirLink = fs.mkdtempSync(path.join(os.tmpdir(), "audit-dirlink-"));
  fs.rmSync(dirLink, { recursive: true });
  fs.symlinkSync(path.join(repo, "scripts"), dirLink);
  try {
    await symlinkLaunchRows(path.join(dirLink, "auditor.mjs"), "symlinked directory launch");
  } finally {
    fs.rmSync(dirLink, { force: true });
  }
});

await t(async () => {
  assert.equal(isDirectRun(undefined), false);
  assert.equal(isDirectRun(""), false);
  assert.equal(isDirectRun(path.join(repo, "scripts", "witness.mjs")), false);
  assert.equal(isDirectRun(auditorPath), true);
});

await t(async () => {
  // runAuditor({ now }) is a caller-supplied clock kept for test injection. Bad values are refused
  // with one message before chdir/fetch and before any receipt is written.
  const bad = [undefined, "", "   ", 123, null, new Date(nowMs), "garbage", "2026-12-20", "2026-02-30T00:00:00Z", "2026-12-20T04:00:00"];
  for (const now of bad) {
    const dir = prepare(signedRow(statementAt(iso(-60 * 1000))));
    const beforeFetch = globalThis.fetch;
    const beforeCwd = process.cwd();
    await assert.rejects(() => sealAudit({ cwd: dir, now, fetchImpl }), (e) => e instanceof Error && e.message === "audit clock must be an ISO timestamp", String(now));
    assert.equal(auditRows(dir), 0, "bad clock writes no receipt");
    assert.equal(globalThis.fetch, beforeFetch);
    assert.equal(process.cwd(), beforeCwd);
  }
  for (const now of [NOW, NOW.replace(/\.\d{3}Z$/, "Z"), NOW.replace(/\.\d{3}Z$/, "+00:00")]) {
    const dir = prepare(signedRow(statementAt(iso(-60 * 1000))));
    const s = await sealAudit({ cwd: dir, now, fetchImpl });
    assert.equal(s.audited_at, now);
  }
});

await t(async () => {
  const marker = async () => { throw new Error("marker fetch"); };
  const saved = globalThis.fetch;
  const cwdBefore = process.cwd();
  globalThis.fetch = marker;
  try {
    let called = 0;
    const dir = prepare(chainRow());
    const s = await sealAudit({ cwd: dir, now: NOW, fetchImpl: async () => { called++; return { json: async () => ({ hash: "x" }) }; } });
    assert.ok(called >= 1, "fetchImpl is used for the live head check");
    assert.equal(s.live_checks[0].ok, true);
    assert.equal(globalThis.fetch, marker, "fetch restored after success");
    assert.equal(process.cwd(), cwdBefore, "cwd restored after success");
    await assert.rejects(() => sealAudit({ cwd: dir, now: "garbage", fetchImpl: marker }));
    assert.equal(globalThis.fetch, marker, "fetch restored after refusal");
    const key = process.env.AUDITOR_ED25519_PKCS8;
    delete process.env.AUDITOR_ED25519_PKCS8;
    try {
      await assert.rejects(() => sealAudit({ cwd: dir, now: NOW, fetchImpl: marker }));
    } finally {
      process.env.AUDITOR_ED25519_PKCS8 = key;
    }
    assert.equal(globalThis.fetch, marker, "fetch restored after failure");
    assert.equal(process.cwd(), cwdBefore, "cwd restored after failure");
    const other = fs.mkdtempSync(path.join(os.tmpdir(), "audit-cwd-"));
    process.chdir(other);
    try {
      await sealAudit({ cwd: dir, now: NOW, fetchImpl: async () => ({ json: async () => ({ hash: "x" }) }) });
      assert.equal(fs.realpathSync(process.cwd()), fs.realpathSync(other), "cwd restored to the caller's directory");
    } finally {
      process.chdir(cwdBefore);
    }
  } finally {
    globalThis.fetch = saved;
  }
});

await t(async () => {
  for (const pin of ["", "  \n", "\n"]) {
    const dir = prepare(signedRow(statementAt(iso(-60 * 1000))));
    fs.writeFileSync(path.join(dir, "keys", "witness.pub"), pin);
    await assert.rejects(() => sealAudit({ cwd: dir, now: NOW, fetchImpl }), /keys\/witness\.pub is empty/, JSON.stringify(pin));
    assert.equal(auditRows(dir), 0, "empty pin seals no receipt");
  }
});

async function fetchRestoredCheck() {
  const marker = async () => {};
  const saved = globalThis.fetch;
  globalThis.fetch = marker;
  try {
    const dir = prepare(signedRow(statementAt(iso(-60 * 1000))));
    await sealAudit({ cwd: dir, now: NOW, fetchImpl });
    assert.equal(globalThis.fetch, marker);
  } finally {
    globalThis.fetch = saved;
  }
}

async function fetchImplUsedCheck() {
  const dir = prepare(chainRow());
  let called = 0;
  await sealAudit({ cwd: dir, now: NOW, fetchImpl: async () => { called++; return { json: async () => ({ hash: "x" }) }; } });
  assert.ok(called >= 1);
}

async function cwdRestoredCheck() {
  const dir = prepare(signedRow(statementAt(iso(-60 * 1000))));
  const before = process.cwd();
  const other = fs.mkdtempSync(path.join(os.tmpdir(), "audit-cwd-"));
  process.chdir(other);
  try {
    await sealAudit({ cwd: dir, now: NOW, fetchImpl });
    assert.equal(fs.realpathSync(process.cwd()), fs.realpathSync(other));
  } finally {
    process.chdir(before);
  }
}

async function emptyPinCheck() {
  const dir = prepare(signedRow(statementAt(iso(-60 * 1000))));
  fs.writeFileSync(path.join(dir, "keys", "witness.pub"), "");
  await assert.rejects(() => sealAudit({ cwd: dir, now: NOW, fetchImpl }), /keys\/witness\.pub is empty/);
}

async function badClockCheck() {
  const dir = prepare(signedRow(statementAt(iso(-60 * 1000))));
  await assert.rejects(() => sealAudit({ cwd: dir, now: "garbage", fetchImpl }), /audit clock must be an ISO timestamp/);
}

async function emptyClockCheck() {
  const dir = prepare(signedRow(statementAt(iso(-60 * 1000))));
  await assert.rejects(() => sealAudit({ cwd: dir, now: "", fetchImpl }), /audit clock must be an ISO timestamp/);
}

async function symlinkMutantCheck() {
  const link = path.join(repo, ".audit-mutant-link-" + process.pid + ".mjs");
  fs.symlinkSync(path.join("scripts", "auditor.mjs"), link);
  try {
    await symlinkLaunchRows(link, "symlink launch");
  } finally {
    fs.rmSync(link, { force: true });
  }
}

// Mutants run in a throwaway copy of the repo so the working tree is never modified,
// whether the check passes or fails.
async function inTempCopy(file, from, to, check) {
  const copy = fs.mkdtempSync(path.join(os.tmpdir(), "audit-mutant-"));
  try {
    fs.cpSync(repo, copy, { recursive: true, filter: (src) => !src.includes(path.sep + ".git") });
    const target = path.join(copy, file);
    const before = fs.readFileSync(target, "utf8");
    assert.ok(before.includes(from), "mutant pattern present: " + from);
    fs.writeFileSync(target, before.replace(from, to));
    await check(copy);
  } finally {
    fs.rmSync(copy, { recursive: true, force: true });
  }
}

// A mutant is killed when the check, run inside the mutated copy, fails.
async function runInCopy(copy, body) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--input-type=module", "-e", body], { cwd: copy, env: { ...process.env }, stdio: ["ignore", "pipe", "pipe"] });
    let err = "";
    child.stderr.on("data", (c) => { err += c; });
    child.on("close", (code) => resolve({ code, err }));
  });
}


const helperPrelude = [
  'import assert from "node:assert/strict";',
  'import crypto from "node:crypto";',
  'import fs from "node:fs";',
  'import os from "node:os";',
  'import path from "node:path";',
  'import { spawn } from "node:child_process";',
  'import { ZERO, canonicalize, sha256, sign } from "./scripts/lib.mjs";',
  'const kp = () => { const { privateKey } = crypto.generateKeyPairSync("ed25519"); return { privateKey, pkcs8: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"), pub: crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(12).toString("base64url") }; };',
  'const W = kp(); const A = kp(); process.env.AUDITOR_ED25519_PKCS8 = A.pkcs8;',
  'const isoAgo = new Date(Date.now() - 60000).toISOString();',
  'function prep(chains = [], pin = W.pub) { const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mut-run-")); for (const d of ["keys","anchors","audits"]) fs.mkdirSync(path.join(dir, d)); fs.writeFileSync(path.join(dir, "keys", "witness.pub"), pin); fs.writeFileSync(path.join(dir, "keys", "auditor.pub"), A.pub); const st = { spec: "AZRT-ANCHOR-1.0", n: 1, prev_statement_hash: ZERO, observed_at: isoAgo, heads: { chains, stores: {} } }; const text = canonicalize(st); fs.writeFileSync(path.join(dir, "anchors", "log.jsonl"), JSON.stringify({ statement: st, statement_hash: sha256(text), public_key: W.pub, sig: sign(W.privateKey, text) }) + "\\n"); return dir; }',
  'const rows = (dir) => { const p = path.join(dir, "audits", "log.jsonl"); return fs.existsSync(p) ? fs.readFileSync(p, "utf8").trim().split("\\n").filter(Boolean).length : 0; };',
  'const { runAuditor } = await import("./scripts/auditor.mjs");',
].join("\n");

const mutantChecks = [
  ["now validation removed", "scripts/auditor.mjs", 'typeof now !== "string" || now.trim() === "" || parseTime(now) == null', "false",
    'const dir = prep(); await assert.rejects(() => runAuditor({ cwd: dir, now: "garbage" }), /audit clock must be an ISO timestamp/);'],
  ["now validation accepts non-strings", "scripts/auditor.mjs", 'typeof now !== "string" || ', "",
    'const dir = prep(); await assert.rejects(() => runAuditor({ cwd: dir, now: 123 }), /audit clock must be an ISO timestamp/);'],
  ["fetch not restored", "scripts/auditor.mjs", "    globalThis.fetch = previousFetch;\n", "",
    'const marker = async () => {}; globalThis.fetch = marker; const dir = prep(); await runAuditor({ cwd: dir, now: new Date().toISOString(), fetchImpl: async () => ({}) }); assert.equal(globalThis.fetch, marker);'],
  ["fetchImpl ignored", "scripts/auditor.mjs", "  if (fetchImpl) globalThis.fetch = fetchImpl;\n", "",
    'const dir = prep([{ c: "acts", seq: 1, h: "x" }]); let called = 0; await runAuditor({ cwd: dir, now: new Date().toISOString(), fetchImpl: async () => { called++; return { json: async () => ({ hash: "x" }) }; } }); assert.ok(called >= 1);'],
  ["empty witness pin accepted", "scripts/auditor.mjs", 'if (!pinnedWitness) throw new Error("keys/witness.pub is empty");', "",
    'const dir = prep([], ""); await assert.rejects(() => runAuditor({ cwd: dir, now: new Date().toISOString() }), /keys\\/witness\\.pub is empty/);'],
  ["cwd not restored", "scripts/auditor.mjs", "    process.chdir(previousCwd);\n", "",
    'const dir = prep(); const other = fs.mkdtempSync(path.join(os.tmpdir(), "mut-cwd-")); process.chdir(other); await runAuditor({ cwd: dir, now: new Date().toISOString() }); assert.equal(fs.realpathSync(process.cwd()), fs.realpathSync(other));'],
  ["isDirectRun without realpath", "scripts/auditor.mjs", "return fs.realpathSync(path.resolve(arg)) === fs.realpathSync(self);", "return path.resolve(arg) === self;",
    'const dir = prep(); const link = path.join(process.cwd(), ".mut-link-" + process.pid + ".mjs"); fs.symlinkSync("scripts/auditor.mjs", link); try { const code = await new Promise((res) => { const c = spawn(process.execPath, ["--import", path.join(process.cwd(), "tests/fixtures/refuse-network.mjs"), link], { cwd: dir, stdio: "ignore" }); c.on("close", res); }); assert.equal(rows(dir), 1, "exit " + code); } finally { fs.rmSync(link, { force: true }); }'],
];

const treeBefore = fs.readFileSync(auditorPath, "utf8");
for (const [label, file, from, to, body] of mutantChecks) {
  await t(async () => {
    // Unmutated copy passes the check, so a failure below is caused by the mutant.
    await inTempCopy(file, from, from, async (copy) => {
      const r = await runInCopy(copy, helperPrelude + "\n" + body);
      assert.equal(r.code, 0, "control failed: " + label + "\n" + r.err);
    });
    await inTempCopy(file, from, to, async (copy) => {
      const r = await runInCopy(copy, helperPrelude + "\n" + body);
      assert.notEqual(r.code, 0, "mutant survived: " + label);
    });
    assert.equal(fs.readFileSync(auditorPath, "utf8"), treeBefore, "working tree untouched: " + label);
  });
}
assert.equal(fs.readFileSync(sourcePath, "utf8"), original);

console.log(`audit-statement: ${n} passed`);
