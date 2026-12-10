// RFC 3161 handling: a rejected TSA reply is never a token; late tokens heal; audit verdict gate.
// No network, no secrets. Run: node tests/tsa.test.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { canonicalize, readJsonl } from "../scripts/lib.mjs";
import { classifyTsa, inspectToken, parseReplyText, requestToken, verifyToken } from "../scripts/tsa.mjs";
import { gateVerdict } from "../scripts/audit-verdict-gate.mjs";

let n = 0; const t = (f) => { f(); n++; };
const ta = async (f) => { await f(); n++; };
const rows = readJsonl("anchors/log.jsonl");
const row247 = rows.find((r) => r.statement.n === 247);
const text247 = canonicalize(row247.statement);
const good = row247.tsa.token;
const rejected = "tests/fixtures/freetsa-rejected.tsr";

// The exact bytes freetsa returned for statements 248/250/251.
t(() => assert.equal(inspectToken(rejected).granted, false));
t(() => assert.match(inspectToken(rejected).status, /Rejected/));
t(() => assert.equal(inspectToken(good).granted, true));
t(() => assert.equal(inspectToken("tests/tsa.test.mjs").status, "unparseable"));
t(() => assert.equal(parseReplyText("Status info:\nStatus: Rejected.\nStatus description: x\n").granted, false));
t(() => assert.equal(verifyToken(text247, good), true));
t(() => assert.equal(verifyToken(text247 + " ", good), false));  // different bytes
t(() => assert.equal(verifyToken(text247, rejected), false));

const resp = (file, ok = true, status = 200) => async () => ({ ok, status, arrayBuffer: async () => fs.readFileSync(file) });
const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "tsa-t-")), "x.tsr");
const noSleep = async () => {};

await ta(async () => {
  // rejected reply on every attempt: throws and writes nothing
  await assert.rejects(() => requestToken(text247, out, { fetchImpl: resp(rejected), attempts: 3, sleep: noSleep }), /not granted/);
  assert.equal(fs.existsSync(out), false);
});
await ta(async () => {
  await assert.rejects(() => requestToken(text247, out, { fetchImpl: resp(good, false, 502), attempts: 2, sleep: noSleep }), /HTTP 502/);
  assert.equal(fs.existsSync(out), false);
});
await ta(async () => {
  // a granted token over other bytes is refused
  await assert.rejects(() => requestToken(text247 + "x", out, { fetchImpl: resp(good), attempts: 1, sleep: noSleep }), /does not verify/);
  assert.equal(fs.existsSync(out), false);
});
await ta(async () => {
  // rejected twice, then a good token: retries and keeps the good one
  let calls = 0;
  const f = async () => (++calls < 3 ? resp(rejected)() : resp(good)());
  const got = await requestToken(text247, out, { fetchImpl: f, attempts: 4, sleep: noSleep });
  assert.equal(got.attempts, 3);
  assert.equal(verifyToken(text247, out), true);
});

// Classification of every row in the real log (current repo state).
const now = Date.parse("2026-12-10T00:00:00Z");
const cls = (r, late = false) => classifyTsa(r, { verify: (tok) => verifyToken(canonicalize(r.statement), tok), lateVerify: () => late, now });
t(() => assert.equal(cls(row247), "ok"));
t(() => assert.equal(cls(rows.find((r) => r.statement.n === 248)), "bad"));
t(() => assert.equal(cls(rows.find((r) => r.statement.n === 248), true), "late"));
t(() => assert.equal(cls(rows.find((r) => r.statement.n === 249)), "missing"));
t(() => assert.equal(classifyTsa({ statement: { observed_at: "2026-12-09T23:00:00Z" }, tsa: null }, { verify: () => false, now }), "pending"));

// Audit verdict gate: red unless AUDIT-PASS.
const line = (verdict, findings = []) => JSON.stringify({ statement: { n: 9, verdict, findings } });
t(() => assert.equal(gateVerdict(line("AUDIT-PASS")).ok, true));
t(() => assert.equal(gateVerdict(line("AUDIT-FAIL", [{ n: 248, code: "AUDIT-TSA-BAD" }])).ok, false));
t(() => assert.match(gateVerdict(line("AUDIT-FAIL", [{ n: 248, code: "AUDIT-TSA-BAD" }])).message, /AUDIT-TSA-BAD@248/));
t(() => assert.equal(gateVerdict(line("AUDIT-EMPTY")).ok, false));
t(() => assert.equal(gateVerdict("not json").ok, false));
t(() => assert.equal(gateVerdict("{}").ok, false));
console.log(`tsa: ${n} passed`);
