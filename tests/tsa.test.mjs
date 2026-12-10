// RFC 3161 handling: a rejected TSA reply is never a token; late tokens heal; audit verdict gate.
// No network, no secrets. Run: node tests/tsa.test.mjs
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { canonicalize, readJsonl } from "../scripts/lib.mjs";
import { TSA_AUTHORITIES, assessRowTsa, classifyTsa, inspectToken, matchAuthority, parseReplyText, requestToken, verifyToken } from "../scripts/tsa.mjs";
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
t(() => assert.equal(parseReplyText("Status: Granted with mods.\nTime stamp: Dec 10 00:00:00 2026 GMT\n").granted, false));
t(() => assert.equal(parseReplyText("Status: Granted.\nTime stamp: Dec 10 00:00:00 2026 GMT\n").granted, true));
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

// Sectigo fixture: a real Granted reply over tests/fixtures/sectigo-granted-data.bin.
const sectigoTok = "tests/fixtures/sectigo-granted.tsr";
const sectigoData = fs.readFileSync("tests/fixtures/sectigo-granted-data.bin");
const pinsDoc = fs.readFileSync("docs/tsa-pins.md", "utf8");
t(() => assert.equal(inspectToken(sectigoTok).granted, true));
t(() => assert.equal(verifyToken(sectigoData, sectigoTok), true));
t(() => assert.equal(matchAuthority(sectigoData, sectigoTok).id, "sectigo"));
t(() => assert.equal(matchAuthority(sectigoData, sectigoTok).authority, "https://timestamp.sectigo.com"));
t(() => assert.equal(matchAuthority(text247, good).id, "freetsa"));
t(() => assert.equal(verifyToken(sectigoData + " ", sectigoTok), false));
// Wrong chain: Sectigo token against freetsa pins, and the freetsa token against Sectigo pins.
t(() => assert.equal(verifyToken(sectigoData, sectigoTok, { authorities: [TSA_AUTHORITIES[0]] }), false));
t(() => assert.equal(verifyToken(text247, good, { authorities: [TSA_AUTHORITIES[1]] }), false));
// Embedded certificates can reach USERTrust. A different intermediate must still be refused.
t(() => assert.equal(verifyToken(sectigoData, sectigoTok, { authorities: [{ id: "wrong", authority: "https://timestamp.sectigo.com", url: "https://timestamp.sectigo.com", caFile: "sectigo-usertrust-rsa-ca.pem", untrustedFiles: ["freetsa-cacert.pem"], pinChain: true }] }), false));
const swapped = fs.mkdtempSync(path.join(os.tmpdir(), "tsa-keys-"));
fs.cpSync("keys", swapped, { recursive: true });
fs.copyFileSync("keys/freetsa-cacert.pem", path.join(swapped, "sectigo-tsa-ca-r41.pem"));
t(() => assert.equal(verifyToken(sectigoData, sectigoTok, { keysDir: swapped }), false));
for (const pin of TSA_AUTHORITIES.find((a) => a.id === "sectigo").pins) {
  t(() => {
    const fp = execFileSync("openssl", ["x509", "-in", path.join("keys", pin.file), "-noout", "-fingerprint", "-sha256"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
    assert.ok(fp.toUpperCase().includes(pin.sha256));
    assert.ok(pinsDoc.includes(pin.sha256));
    assert.ok(pinsDoc.includes(pin.source));
    assert.ok(pinsDoc.includes(pin.file));
  });
}
t(() => {
  const a = execFileSync("openssl", ["x509", "-in", "keys/sectigo-tsa-root-r46.pem", "-noout", "-pubkey"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
  const b = execFileSync("openssl", ["x509", "-in", "keys/sectigo-tsa-root-r46-usertrust.pem", "-noout", "-pubkey"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
  assert.equal(a, b);
});

await ta(async () => {
  // freetsa answers first when it returns a token that verifies. Sectigo is not called.
  const seen = [];
  const got = await requestToken(text247, out, { fetchImpl: async (url) => { seen.push(url); return resp(good)(); }, attempts: 4, sleep: noSleep });
  assert.deepEqual(seen, ["https://freetsa.org/tsr"]);
  assert.equal(got.id, "freetsa");
  assert.equal(got.authority, "https://freetsa.org");
});
const out2 = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "tsa-t-")), "y.tsr");
await ta(async () => {
  // freetsa rejected (the 248 body), then Sectigo Granted. Order is the default list.
  const seen = [];
  const fetchImpl = async (url) => {
    seen.push(url);
    return String(url).includes("freetsa") ? resp(rejected)() : resp(sectigoTok)();
  };
  const got = await requestToken(sectigoData, out2, { fetchImpl, attempts: 2, sleep: noSleep });
  assert.deepEqual(seen, ["https://freetsa.org/tsr", "https://freetsa.org/tsr", "https://timestamp.sectigo.com"]);
  assert.equal(got.id, "sectigo");
  assert.equal(got.attempts, 1);
  assert.equal(verifyToken(sectigoData, out2), true);
  assert.notEqual(fs.readFileSync(out2).length, fs.readFileSync(rejected).length);
});
await ta(async () => {
  const missed = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "tsa-t-")), "z.tsr");
  await assert.rejects(() => requestToken(text247, missed, {
    authorities: [{ ...TSA_AUTHORITIES[0], url: "http://timestamp.sectigo.com" }],
    fetchImpl: async () => { throw new Error("should not fetch"); },
    attempts: 1,
    sleep: noSleep,
  }), /plain-HTTP/);
  assert.equal(fs.existsSync(missed), false);
});

// 248, 250, 251 are rejected freetsa replies. Nothing here marks them passing without a late token that verifies over their bytes.
for (const badN of [248, 250, 251]) {
  const row = rows.find((r) => r.statement.n === badN);
  const text = canonicalize(row.statement);
  t(() => assert.equal(assessRowTsa(row, text).state, "bad"));
  t(() => assert.notEqual(assessRowTsa(row, text).state, "ok"));
  t(() => assert.equal(assessRowTsa(row, text, { lateFile: rejected }).state, "bad"));
  t(() => assert.equal(assessRowTsa(row, text, { lateFile: sectigoTok }).state, "bad"));
  t(() => assert.equal(assessRowTsa(row, text, { lateFile: good }).state, "bad"));
  t(() => assert.equal(verifyToken(text, row.tsa.token), false));
}
const bad247 = { statement: row247.statement, tsa: { token: rejected, authority: "https://freetsa.org" } };
t(() => assert.equal(assessRowTsa(bad247, text247, { lateFile: rejected }).state, "bad"));
t(() => assert.equal(assessRowTsa(bad247, text247, { lateFile: good }).state, "late"));
t(() => assert.equal(assessRowTsa(bad247, text247, { lateFile: good }).tsa_id, "freetsa"));
t(() => {
  const src = fs.readFileSync("scripts/auditor.mjs", "utf8");
  assert.match(src, /assessRowTsa/);
  assert.match(src, /tsa_issuers/);
  assert.match(src, /AUDIT-TSA-BAD/);
  assert.match(src, /AUDIT-TSA-MISSING/);
});
console.log(`tsa: ${n} passed`);
