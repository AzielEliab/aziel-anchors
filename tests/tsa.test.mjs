// RFC 3161 handling: a rejected TSA reply is never a token; late tokens heal; audit verdict gate.
// No network, no secrets. Run: node tests/tsa.test.mjs
import assert from "node:assert/strict";
// TSA text output and faketime follow the process time zone; pin UTC so the suite
// gives the same result under any caller TZ (for example Pacific/Auckland).
process.env.TZ = "UTC";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { canonicalize, readJsonl } from "../scripts/lib.mjs";
import { TSA_AUTHORITIES, TSA_GEN_TIME_SKEW_MS, assessRowTsa, certHasTimeStampingEku, claimsAgree, classifyTsa, genTimeOk, inspectToken, locateSigner, matchAuthority, parseCmsSerial, parseImprint, parseReplyText, pinsOk, primaryGenTimeOk, requestToken, signerIds, verifyToken } from "../scripts/tsa.mjs";
import { gateVerdict } from "../scripts/audit-verdict-gate.mjs";

globalThis.fetch = async () => { throw new Error("tests must not contact a TSA; pass fetchImpl"); };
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
t(() => assert.equal(parseReplyText("Status: Granted with mods.\n", "TST info:\nTime stamp: Dec 10 00:00:00 2026 GMT\n").granted, false));
t(() => assert.equal(parseReplyText("Status: Granted.\nTime stamp: Dec 10 00:00:00 2026 GMT\n").granted, false));
t(() => assert.equal(parseReplyText("Status: Granted.\n", "TST info:\nTime stamp: Dec 10 00:00:00 2026 GMT\n").granted, true));
t(() => assert.equal(parseReplyText("Status: Granted.\n", "TST info:\nTime stamp: A\nTime stamp: B\n").gen_time, null));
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
  // Right statement bytes, but this Granted token was minted for a different query. The nonce does not match.
  await assert.rejects(() => requestToken(text247, out, { fetchImpl: resp(good), attempts: 1, sleep: noSleep }), /does not verify/);
  assert.equal(fs.existsSync(out), false);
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

t(() => assert.deepEqual(TSA_AUTHORITIES.map((a) => a.url), ["https://freetsa.org/tsr", "https://timestamp.sectigo.com"]));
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
const freetsaLate = { authority: "https://freetsa.org", tsa_id: "freetsa" };
t(() => assert.equal(assessRowTsa(bad247, text247, { lateFile: good, lateMeta: freetsaLate }).state, "late"));
t(() => assert.equal(assessRowTsa(bad247, text247, { lateFile: good, lateMeta: freetsaLate }).tsa_id, "freetsa"));
t(() => assert.equal(assessRowTsa(bad247, text247, { lateFile: good, lateMeta: {} }).state, "bad"));
t(() => assert.equal(assessRowTsa(bad247, text247, { lateFile: good }).state, "bad"));
t(() => assert.equal(assessRowTsa(bad247, text247, { lateFile: good, lateMeta: { authority: "https://freetsa.org" } }).state, "bad"));
t(() => assert.equal(assessRowTsa(bad247, text247, { lateFile: good, lateMeta: { tsa_id: "freetsa" } }).state, "bad"));
t(() => assert.equal(assessRowTsa(row247, text247).state, "ok"));

const sectigoGt = Date.parse(inspectToken(sectigoTok).gen_time.replace(/\s+/g, " "));
const sectigoRow = (observedAt, tsa) => ({ statement: { n: 1, observed_at: observedAt }, tsa: { token: sectigoTok, authority: "https://timestamp.sectigo.com", tsa_id: "sectigo", ...tsa } });
t(() => assert.equal(assessRowTsa(sectigoRow(new Date(sectigoGt).toISOString()), sectigoData).state, "ok"));
t(() => assert.equal(assessRowTsa(sectigoRow(new Date(sectigoGt - 24 * 3600 * 1000 - 1000).toISOString()), sectigoData).state, "bad"));
t(() => assert.notEqual(assessRowTsa(sectigoRow(new Date(sectigoGt - 24 * 3600 * 1000 - 1000).toISOString()), sectigoData).state, "ok"));
t(() => assert.equal(assessRowTsa(sectigoRow(new Date(sectigoGt - 24 * 3600 * 1000 - 1000).toISOString()), sectigoData, {
  lateFile: sectigoTok,
  lateMeta: { authority: "https://timestamp.sectigo.com", tsa_id: "sectigo" },
}).state, "late"));
t(() => assert.equal(assessRowTsa(sectigoRow(new Date(sectigoGt).toISOString(), { authority: "https://freetsa.org" }), sectigoData).state, "bad"));
t(() => assert.equal(assessRowTsa(sectigoRow(new Date(sectigoGt).toISOString(), { tsa_id: "freetsa" }), sectigoData).state, "bad"));
t(() => assert.equal(assessRowTsa(sectigoRow(new Date(sectigoGt - 24 * 3600 * 1000 - 1000).toISOString()), sectigoData, {
  lateFile: sectigoTok,
  lateMeta: { authority: "https://freetsa.org", tsa_id: "sectigo" },
}).state, "bad"));
const hourEarly = new Date(sectigoGt + 60 * 60 * 1000).toISOString();
const monthEarly = new Date(sectigoGt + 30 * 24 * 3600 * 1000).toISOString();
const sectigoLate = { authority: "https://timestamp.sectigo.com", tsa_id: "sectigo" };
t(() => assert.equal(TSA_GEN_TIME_SKEW_MS, 300000));
const earlyBy = (ms) => new Date(sectigoGt + ms).toISOString();
for (const ms of [299999, 300000]) {
  t(() => assert.equal(assessRowTsa(sectigoRow(earlyBy(ms)), sectigoData).state, "ok"));
  t(() => assert.equal(assessRowTsa({ statement: { n: 1, observed_at: earlyBy(ms) }, tsa: { token: rejected, authority: "https://freetsa.org" } }, sectigoData, { lateFile: sectigoTok, lateMeta: sectigoLate }).state, "late"));
}
for (const ms of [300001, 301000]) {
  t(() => assert.equal(assessRowTsa(sectigoRow(earlyBy(ms)), sectigoData).state, "bad"));
  t(() => assert.equal(assessRowTsa({ statement: { n: 1, observed_at: earlyBy(ms) }, tsa: { token: rejected, authority: "https://freetsa.org" } }, sectigoData, { lateFile: sectigoTok, lateMeta: sectigoLate }).state, "bad"));
}
for (const observedAt of [hourEarly, monthEarly]) {
  t(() => assert.equal(assessRowTsa(sectigoRow(observedAt), sectigoData).state, "bad"));
  t(() => assert.equal(assessRowTsa(sectigoRow(observedAt), sectigoData, { lateFile: sectigoTok, lateMeta: sectigoLate }).state, "bad"));
}
t(() => assert.equal(primaryGenTimeOk("not-a-date", "not-a-time"), false));
t(() => assert.equal(primaryGenTimeOk("2026-12-10T00:00:00.000Z", ""), false));
t(() => assert.equal(genTimeOk("2026-12-10T00:00:00.000Z", "nope", { graceMs: Infinity }), false));
t(() => assert.equal(claimsAgree({}, { id: "sectigo", authority: "https://timestamp.sectigo.com" }, { requireBoth: true }), false));
t(() => assert.equal(claimsAgree(null, { id: "sectigo", authority: "https://timestamp.sectigo.com" }, { requireBoth: true }), false));
t(() => assert.equal(claimsAgree({ authority: "https://timestamp.sectigo.com" }, { id: "sectigo", authority: "https://timestamp.sectigo.com" }, { requireBoth: true }), false));
t(() => assert.equal(claimsAgree({ tsa_id: "sectigo" }, { id: "sectigo", authority: "https://timestamp.sectigo.com" }, { requireBoth: true }), false));
t(() => assert.equal(claimsAgree(sectigoLate, { id: "sectigo", authority: "https://timestamp.sectigo.com" }, { requireBoth: true }), true));
t(() => assert.equal(claimsAgree({ authority: "https://freetsa.org" }, { id: "freetsa", authority: "https://freetsa.org" }), true));
const freetsaVerified = { id: "freetsa", authority: "https://freetsa.org" };
t(() => assert.equal(claimsAgree({ authority: "https://freetsa.org", tsa_id: "sectigo" }, freetsaVerified, { requireBoth: true }), false));
t(() => assert.equal(claimsAgree({ authority: "https://freetsa.org", tsa_id: "" }, freetsaVerified, { requireBoth: true }), false));
t(() => assert.equal(claimsAgree({ authority: "https://freetsa.org", tsa_id: "freetsa" }, freetsaVerified, { requireBoth: true }), true));
t(() => assert.equal(genTimeOk("2026-12-10T05:55:52.000Z", "not-a-time"), false));
t(() => assert.equal(primaryGenTimeOk("not-a-date", "Dec 10 05:55:52 2026 GMT"), false));
t(() => assert.equal(genTimeOk("2026-12-10T05:55:52.000Z", "not-a-time"), false));
t(() => assert.equal(primaryGenTimeOk("not-a-date", "Dec 10 05:55:52 2026 GMT"), false));
t(() => assert.equal(assessRowTsa({ statement: { n: 1, observed_at: new Date(sectigoGt).toISOString() }, tsa: { token: rejected, authority: "https://freetsa.org" } }, sectigoData, {
  lateFile: sectigoTok,
  lateMeta: { authority: "https://timestamp.sectigo.com", tsa_id: "freetsa" },
}).state, "bad"));
t(() => assert.equal(assessRowTsa({ statement: { n: 1, observed_at: new Date(sectigoGt).toISOString() }, tsa: { token: rejected, authority: "https://freetsa.org" } }, sectigoData, {
  lateFile: sectigoTok,
  lateMeta: { authority: "https://timestamp.sectigo.com", tsa_id: "sectigo" },
}).state, "late"));
t(() => assert.equal(parseCmsSerial("14044904342208178637"), "C2E986160DA8E9CD"));
t(() => assert.equal(parseCmsSerial("0xE74EF255B0504FFADBA6DFF7FC8BA315"), "E74EF255B0504FFADBA6DFF7FC8BA315"));
t(() => assert.equal(parseCmsSerial("255"), "FF"));
t(() => assert.equal(parseCmsSerial("0x00ff"), "FF"));
t(() => assert.notEqual(parseCmsSerial("255"), "255"));
t(() => assert.equal(signerIds("signerInfos:\n        d.issuerAndSerialNumber:\n          serialNumber: 255\n").serial, "FF"));
t(() => assert.equal(signerIds("signerInfos:\n        d.issuerAndSerialNumber:\n          serialNumber: 0x255\n").serial, "255"));
t(() => assert.equal(TSA_AUTHORITIES.find((a) => a.id === "freetsa").pinChain, true));
t(() => assert.equal(fs.existsSync("keys/freetsa-cacert.pem") && fs.existsSync("keys/freetsa-tsa.crt"), true));

// Synthetic attacker intermediate. The public R37 leaf is embedded, and so is a leaf that
// chains through the pinned intermediate. The SignerInfo certificate does not.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tsa-synth-"));
  const qx = (args) => execFileSync("openssl", args, { stdio: ["ignore", "pipe", "pipe"], cwd: dir });
  const cnf = `[ req ]
distinguished_name = dn
prompt = no
[ dn ]
CN = unused
[ v3_ca ]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[ v3_int ]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
extendedKeyUsage = critical,timeStamping
[ v3_leaf ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
[ v3_ca_signer ]
basicConstraints = critical,CA:TRUE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
[ v3_client ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,clientAuth
[ tsa ]
default_tsa = tsa_config
[ tsa_config ]
serial = serial.txt
digests = sha1,sha256,sha384,sha512
signer_digest = sha256
crypto_device = builtin
accuracy = secs:1
ordering = no
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha1
default_policy = 1.2.3.4.1
other_policies = 1.2.3.4.1
`;
  fs.writeFileSync(path.join(dir, "cnf"), cnf);
  fs.writeFileSync(path.join(dir, "serial.txt"), "01\n");
  const issue = (name, ext, ca, cakey) => {
    qx(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", `${name}.key`, "-out", `${name}.csr`, "-subj", `/CN=${name}`]);
    qx(["x509", "-req", "-in", `${name}.csr`, "-CA", ca, "-CAkey", cakey, "-CAcreateserial", "-out", `${name}.pem`, "-days", "3650", "-extfile", "cnf", "-extensions", ext]);
  };
  qx(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "root.key", "-out", "root.pem", "-days", "3650", "-subj", "/CN=Synth Root", "-config", "cnf", "-extensions", "v3_ca"]);
  issue("good-int", "v3_int", "root.pem", "root.key");
  issue("atk-int", "v3_int", "root.pem", "root.key");
  issue("good-leaf", "v3_leaf", "good-int.pem", "good-int.key");
  issue("atk-leaf", "v3_leaf", "atk-int.pem", "atk-int.key");
  issue("ca-signer", "v3_ca_signer", "good-int.pem", "good-int.key");
  issue("client", "v3_client", "good-int.pem", "good-int.key");
  qx(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "s255.key", "-out", "s255.csr", "-subj", "/CN=serial255"]);
  qx(["x509", "-req", "-in", "s255.csr", "-CA", "root.pem", "-CAkey", "root.key", "-set_serial", "255", "-out", "s255.pem", "-days", "3650", "-extfile", "cnf", "-extensions", "v3_leaf"]);
  qx(["ts", "-reply", "-in", path.resolve(sectigoTok), "-token_out", "-out", "sec.der"]);
  qx(["pkcs7", "-inform", "DER", "-in", "sec.der", "-print_certs", "-out", "sec-certs.pem"]);
  const blocks = fs.readFileSync(path.join(dir, "sec-certs.pem"), "utf8").match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
  const r37 = blocks.find((block) => {
    const file = path.join(dir, "probe.pem");
    fs.writeFileSync(file, block + "\n");
    return qx(["x509", "-in", "probe.pem", "-noout", "-subject"]).toString().includes("Time Stamping Signer R37");
  });
  fs.writeFileSync(path.join(dir, "r37.pem"), r37 + "\n");
  fs.writeFileSync(path.join(dir, "data.txt"), "hello synth\n");
  qx(["ts", "-query", "-data", "data.txt", "-sha256", "-cert", "-out", "q.tsq"]);
  qx(["ts", "-query", "-data", "data.txt", "-sha1", "-cert", "-out", "q1.tsq"]);
  fs.writeFileSync(path.join(dir, "atk-chain.pem"), [fs.readFileSync(path.join(dir, "atk-int.pem")), fs.readFileSync(path.join(dir, "good-leaf.pem")), fs.readFileSync(path.join(dir, "r37.pem"))].join(""));
  fs.writeFileSync(path.join(dir, "ca-chain.pem"), [fs.readFileSync(path.join(dir, "good-int.pem")), fs.readFileSync(path.join(dir, "good-leaf.pem")), fs.readFileSync(path.join(dir, "r37.pem"))].join(""));
  const reply = (key, signer, chain, query, out) => qx(["ts", "-reply", "-config", "cnf", "-queryfile", query, "-inkey", key, "-signer", signer, "-chain", chain, "-out", out]);
  reply("atk-leaf.key", "atk-leaf.pem", "atk-chain.pem", "q.tsq", "atk.tsr");
  reply("good-leaf.key", "good-leaf.pem", "good-int.pem", "q.tsq", "good.tsr");
  reply("good-leaf.key", "good-leaf.pem", "good-int.pem", "q1.tsq", "sha1.tsr");
  reply("ca-signer.key", "ca-signer.pem", "ca-chain.pem", "q.tsq", "ca.tsr");
  const data = fs.readFileSync(path.join(dir, "data.txt"));
  const auth = { id: "synth", authority: "https://synthetic.example", url: "https://synthetic.example/tsr", caFile: "root.pem", untrustedFiles: ["good-int.pem"], pinChain: true };
  const opts = { authorities: [auth], keysDir: dir };
  const bag = (tsr) => {
    qx(["ts", "-reply", "-in", tsr, "-token_out", "-out", "bag.der"]);
    return qx(["pkcs7", "-inform", "DER", "-in", "bag.der", "-print_certs", "-noout"]).toString();
  };
  t(() => assert.match(qx(["x509", "-in", "ca-signer.pem", "-noout", "-text"]).toString(), /CA:TRUE/));
  t(() => assert.match(bag("atk.tsr"), /Time Stamping Signer R37/));
  t(() => assert.match(bag("atk.tsr"), /good-leaf/));
  t(() => assert.match(bag("ca.tsr"), /Time Stamping Signer R37/));
  const leaf = path.join(dir, "good-leaf.pem");
  const leafSerial = qx(["x509", "-in", "good-leaf.pem", "-noout", "-serial"]).toString().replace(/serial=/i, "").trim();
  const leafSha1 = qx(["x509", "-in", "good-leaf.pem", "-noout", "-fingerprint", "-sha1"]).toString().replace(/^.*=/, "").replace(/:/g, "").trim().toUpperCase();
  const norm = (value) => String(value).replace(/^0x/i, "").replace(/^0+/, "").toUpperCase() || "0";
  t(() => assert.equal(locateSigner([leaf], { serial: norm(leafSerial), ess: leafSha1 }), leaf));
  t(() => assert.equal(locateSigner([leaf], { serial: "FF", ess: leafSha1 }), null));
  t(() => assert.equal(locateSigner([leaf], { serial: norm(leafSerial), ess: "AA".repeat(20) }), null));
  t(() => assert.equal(locateSigner([leaf], { serial: "", ess: "" }), null));
  const s255 = path.join(dir, "s255.pem");
  t(() => assert.equal(locateSigner([s255], { serial: parseCmsSerial("255"), ess: "" }), s255));
  t(() => assert.equal(locateSigner([s255], { serial: parseCmsSerial("0x255"), ess: "" }), null));
  fs.copyFileSync(leaf, path.join(dir, "good-leaf-copy.pem"));
  t(() => assert.equal(locateSigner([leaf, path.join(dir, "good-leaf-copy.pem")], { serial: norm(leafSerial), ess: leafSha1 }), null));
  t(() => assert.equal(certHasTimeStampingEku(leaf), true));
  t(() => assert.equal(certHasTimeStampingEku(path.join(dir, "client.pem")), false));
  t(() => assert.equal(certHasTimeStampingEku(path.join(dir, "root.pem")), false));
  t(() => assert.equal(verifyToken(data, path.join(dir, "good.tsr"), opts), true));
  const goodGen = inspectToken(path.join(dir, "good.tsr")).gen_time;
  const goodEpoch = Math.floor(Date.parse(String(goodGen).replace(/\s+/g, " ")) / 1000);
  t(() => {
    qx(["verify", "-purpose", "timestampsign", "-attime", String(goodEpoch), "-no-CAfile", "-no-CApath", "-no-CAstore", "-CAfile", "root.pem", "-untrusted", "good-int.pem", "good-leaf.pem"]);
    assert.throws(() => qx(["verify", "-purpose", "timestampsign", "-attime", String(goodEpoch + 20 * 365 * 24 * 3600), "-no-CAfile", "-no-CApath", "-no-CAstore", "-CAfile", "root.pem", "-untrusted", "good-int.pem", "good-leaf.pem"]));
  });
  t(() => assert.equal(verifyToken(data, path.join(dir, "atk.tsr"), opts), false));
  t(() => assert.equal(verifyToken(data, path.join(dir, "ca.tsr"), opts), false));
  t(() => assert.equal(verifyToken(data, path.join(dir, "sha1.tsr"), opts), false));
  t(() => assert.match(fs.readFileSync("docs/tsa-pins.md", "utf8"), /SignerInfo/));
  const signQuery = (body) => {
    fs.writeFileSync(path.join(dir, "live.tsq"), Buffer.from(body));
    qx(["ts", "-reply", "-config", "cnf", "-queryfile", "live.tsq", "-inkey", "good-leaf.key", "-signer", "good-leaf.pem", "-chain", "good-int.pem", "-out", "live.tsr"]);
    return fs.readFileSync(path.join(dir, "live.tsr"));
  };
  const first = { ...auth, id: "freetsa", authority: "https://freetsa.org", url: "https://freetsa.org/tsr" };
  const second = { ...auth, id: "sectigo", authority: "https://timestamp.sectigo.com", url: "https://timestamp.sectigo.com" };
  await ta(async () => {
    const seen = [];
    const saved = path.join(dir, "first.tsr");
    const got = await requestToken(data, saved, {
      authorities: [first, second], keysDir: dir, attempts: 2, sleep: noSleep,
      fetchImpl: async (url, init) => { seen.push(url); return { ok: true, status: 200, arrayBuffer: async () => signQuery(init.body) }; },
    });
    assert.deepEqual(seen, ["https://freetsa.org/tsr"]);
    assert.equal(got.id, "freetsa");
    assert.equal(verifyToken(data, saved, opts), true);
  });
  await ta(async () => {
    const seen = [];
    const saved = path.join(dir, "fallback.tsr");
    let calls = 0;
    const got = await requestToken(data, saved, {
      authorities: [first, second], keysDir: dir, attempts: 2, sleep: noSleep,
      fetchImpl: async (url, init) => {
        seen.push(url);
        calls++;
        if (String(url).includes("freetsa")) return resp(rejected)();
        return { ok: true, status: 200, arrayBuffer: async () => signQuery(init.body) };
      },
    });
    assert.deepEqual(seen, ["https://freetsa.org/tsr", "https://freetsa.org/tsr", "https://timestamp.sectigo.com"]);
    assert.equal(got.id, "sectigo");
    assert.equal(got.attempts, 1);
    assert.equal(verifyToken(data, saved, opts), true);
    assert.ok(calls >= 3);
  });
  const nonceOut = path.join(dir, "nonce.tsr");
  await ta(async () => {
    await assert.rejects(() => requestToken(data, nonceOut, {
      ...opts,
      fetchImpl: async () => ({ ok: true, status: 200, arrayBuffer: async () => fs.readFileSync(path.join(dir, "good.tsr")) }),
      attempts: 1,
      sleep: noSleep,
    }), /does not verify/);
    assert.equal(fs.existsSync(nonceOut), false);
  });
}
t(() => {
  const src = fs.readFileSync("scripts/auditor.mjs", "utf8");
  assert.match(src, /assessRowTsa/);
  assert.match(src, /tsa_issuers/);
  assert.match(src, /AUDIT-TSA-BAD/);
  assert.match(src, /AUDIT-TSA-MISSING/);
});
const tsaSrc = fs.readFileSync("scripts/tsa.mjs", "utf8");
for (const needle of [
  '"-purpose", "timestampsign"',
  "genTimeMs(genTime)",
  '"cms", "-verify"',
  '"-nointern"',
  '"-no-CAfile", "-no-CApath", "-no-CAstore"',
  "hits.length === 1",
  "certSerial(file) !== ids.serial",
  "!certHashMatches(file, ids.ess)",
  "/Time Stamping/",
  "if (!pinsOk(keysDir, auth)) return false",
  "auth.sameKey",
  "!Number.isFinite(at) || !Number.isFinite(gt)",
  "requireBoth: true",
  "gt < at - skewMs",
]) {
  t(() => assert.ok(tsaSrc.includes(needle), needle));
}
t(() => assert.equal(pinsOk("keys", { sameKey: ["sectigo-tsa-root-r46.pem", "sectigo-tsa-root-r46-usertrust.pem"] }), true));
t(() => assert.equal(pinsOk("keys", { sameKey: ["freetsa-cacert.pem", "sectigo-tsa-root-r46.pem"] }), false));
t(() => assert.equal(pinsOk("keys", TSA_AUTHORITIES.find((a) => a.id === "sectigo")), true));
{
  const tampered = fs.mkdtempSync(path.join(os.tmpdir(), "tsa-pins-"));
  fs.cpSync("keys", tampered, { recursive: true });
  fs.copyFileSync("keys/freetsa-cacert.pem", path.join(tampered, "sectigo-tsa-root-r46.pem"));
  t(() => assert.equal(pinsOk(tampered, TSA_AUTHORITIES.find((a) => a.id === "sectigo")), false));
  t(() => assert.equal(verifyToken(sectigoData, sectigoTok, { keysDir: tampered }), false));
}
{
  const tamperedInt = fs.mkdtempSync(path.join(os.tmpdir(), "tsa-pins-"));
  fs.cpSync("keys", tamperedInt, { recursive: true });
  fs.copyFileSync("keys/freetsa-tsa.crt", path.join(tamperedInt, "sectigo-tsa-ca-r41.pem"));
  t(() => assert.equal(verifyToken(sectigoData, sectigoTok, { keysDir: tamperedInt }), false));
}
const bogusPin = fs.mkdtempSync(path.join(os.tmpdir(), "tsa-bogus-pin-"));
fs.copyFileSync("keys/freetsa-cacert.pem", path.join(bogusPin, "leaf.pem"));
t(() => assert.equal(pinsOk(bogusPin, { pins: [{ file: "leaf.pem", sha256: "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF" }] }), false));
t(() => assert.deepEqual(TSA_AUTHORITIES.find((a) => a.id === "freetsa").pins.map((p) => [p.file, p.sha256]), [
  ["freetsa-cacert.pem", "A6:37:9E:7C:EC:C0:5F:AA:3C:BF:07:60:13:D7:45:E3:27:BB:BA:A3:8C:0B:9A:F2:24:69:D4:70:1D:18:AA:BC"],
  ["freetsa-tsa.crt", "32:E8:41:A9:5C:C1:16:41:01:FF:DE:41:29:8E:F2:FC:75:C1:C4:37:2E:F0:95:E8:8A:6B:BD:47:DF:B1:91:FC"],
]));
{
  const tampered = fs.mkdtempSync(path.join(os.tmpdir(), "tsa-freetsa-pin-"));
  fs.cpSync("keys", tampered, { recursive: true });
  fs.copyFileSync(path.join(tampered, "freetsa-tsa.crt"), path.join(tampered, "freetsa-cacert.pem"));
  t(() => assert.equal(verifyToken(text247, good, { keysDir: tampered }), false));
}
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tsa-attime-"));
  const run = (args) => execFileSync(args[0], args.slice(1), { cwd: dir, stdio: ["ignore", "pipe", "pipe"] });
  const fake = (when, args) => run(["faketime", when, ...args]);
  fs.writeFileSync(path.join(dir, "ext.cnf"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n");
  fs.writeFileSync(path.join(dir, "cnf"), `[tsa]
default_tsa = tsa_config
[tsa_config]
serial = serial.txt
digests = sha256
signer_digest = sha256
crypto_device = builtin
accuracy = secs:1
ordering = no
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha1
default_policy = 1.2.3.4.1
other_policies = 1.2.3.4.1
`);
  fs.writeFileSync(path.join(dir, "serial.txt"), "01\n");
  fs.writeFileSync(path.join(dir, "data.txt"), "attime stub\n");
  fake("2024-01-01 00:00:00", ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "root.key", "-out", "root.pem", "-days", "4000", "-subj", "/CN=Stub Root"]);
  fake("2025-01-01 00:00:00", ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "expired.key", "-out", "expired.csr", "-subj", "/CN=expired-leaf"]);
  fake("2025-01-01 00:00:00", ["openssl", "x509", "-req", "-in", "expired.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial", "-out", "expired.pem", "-extfile", "ext.cnf", "-set_serial", "7", "-days", "365"]);
  run(["openssl", "ts", "-query", "-data", "data.txt", "-sha256", "-cert", "-out", "q.tsq"]);
  fake("2025-07-01 00:00:00", ["openssl", "ts", "-reply", "-config", "cnf", "-queryfile", "q.tsq", "-inkey", "expired.key", "-signer", "expired.pem", "-chain", "root.pem", "-out", "expired.tsr"]);
  fake("2026-06-01 00:00:00", ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "later.key", "-out", "later.csr", "-subj", "/CN=later-leaf"]);
  fake("2026-06-01 00:00:00", ["openssl", "x509", "-req", "-in", "later.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial", "-out", "later.pem", "-extfile", "ext.cnf", "-set_serial", "8", "-days", "800"]);
  fake("2025-07-01 00:00:00", ["openssl", "ts", "-reply", "-config", "cnf", "-queryfile", "q.tsq", "-inkey", "later.key", "-signer", "later.pem", "-chain", "root.pem", "-out", "later.tsr"]);
  const data = fs.readFileSync(path.join(dir, "data.txt"));
  const auth = (leaf) => ({ id: "stub", authority: "https://stub.example", url: "https://stub.example/tsr", caFile: "root.pem", untrustedFiles: [leaf], pinChain: true });
  t(() => assert.match(inspectToken(path.join(dir, "expired.tsr")).gen_time, /Jul +1 00:00:00 2025 GMT/));
  t(() => assert.throws(() => run(["openssl", "ts", "-verify", "-data", "data.txt", "-in", "expired.tsr", "-CAfile", "root.pem", "-untrusted", "expired.pem"])));
  t(() => assert.equal(verifyToken(data, path.join(dir, "expired.tsr"), { keysDir: dir, authorities: [auth("expired.pem")] }), true));
  t(() => assert.match(run(["openssl", "x509", "-in", "later.pem", "-noout", "-dates"]).toString(), /notBefore=Jun +1 00:00:00 2026 GMT/));
  t(() => assert.equal(verifyToken(data, path.join(dir, "later.tsr"), { keysDir: dir, authorities: [auth("later.pem")] }), false));
}
function derLen(len) {
  if (len < 128) return Buffer.from([len]);
  const bytes = [];
  let x = len;
  while (x > 0) { bytes.unshift(x & 0xff); x = Math.floor(x / 256); }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTag(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}
function derSeq(parts) { return derTag(0x30, Buffer.concat(parts)); }
const sectigoRaw = fs.readFileSync(sectigoTok);
assert.equal(sectigoRaw[9], 0x30);
const spoof = "x\nTime stamp: Dec  7 02:00:00 2026 GMT";
const statusInfo = derSeq([
  derTag(0x02, Buffer.from([0])),
  derSeq([derTag(0x0c, Buffer.from(spoof, "utf8"))]),
]);
const rewrapped = derSeq([statusInfo, sectigoRaw.subarray(9)]);
const rewrappedPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "tsa-spoof-")), "spoof.tsr");
fs.writeFileSync(rewrappedPath, rewrapped);
const realEpoch = Math.floor(Date.parse("2026-12-10T05:55:52Z") / 1000);
t(() => assert.equal(inspectToken(rewrappedPath).gen_time, "Dec 10 05:55:52 2026 GMT"));
t(() => assert.equal(genTimeOk("2026-12-10T05:55:52.000Z", inspectToken(rewrappedPath).gen_time, { skewMs: 0, graceMs: 0 }), true));
const spoofRow = {
  statement: { n: 1, observed_at: "2026-12-07T02:00:00.000Z" },
  tsa: { token: rewrappedPath, authority: "https://timestamp.sectigo.com", tsa_id: "sectigo" },
};
t(() => assert.equal(assessRowTsa(spoofRow, sectigoData).state, "bad"));
t(() => {
  const hit = matchAuthority(sectigoData, rewrappedPath);
  assert.equal(hit.attime_epoch, realEpoch);
  assert.equal(hit.gen_time, "Dec 10 05:55:52 2026 GMT");
});
const noTst = derSeq([derSeq([derTag(0x02, Buffer.from([0]))])]);
const noTstPath = path.join(path.dirname(rewrappedPath), "notst.tsr");
fs.writeFileSync(noTstPath, noTst);
t(() => assert.equal(inspectToken(noTstPath).granted, false));
t(() => assert.equal(inspectToken(noTstPath).gen_time, null));
t(() => assert.equal(verifyToken(sectigoData, noTstPath), false));

// Message imprint source: verifyAgainst reads the imprint from the TSTInfo text, not from the
// reply status text. Pin that call so a switch to the status text is caught.
t(() => {
  const src = fs.readFileSync("scripts/tsa.mjs", "utf8");
  assert.match(src, /!imprintOk\(text, tstText \|\| ""\)/);
  assert.doesNotMatch(src, /imprintOk\(text, statusText/);
});
t(() => {
  // The imprint check itself binds the token to the exact statement bytes.
  const parsed = parseImprint(execFileSync("openssl", ["ts", "-reply", "-in", sectigoTok, "-text"], { stdio: ["ignore", "pipe", "pipe"] }).toString());
  assert.ok(parsed && parsed.alg === "sha256" && parsed.imprint.length === 32);
});
console.log(`tsa: ${n} passed`);
