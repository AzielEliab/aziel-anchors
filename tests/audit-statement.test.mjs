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
import { runAuditor as sealAudit } from "../scripts/auditor.mjs";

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

console.log(`audit-statement: ${n} passed`);
