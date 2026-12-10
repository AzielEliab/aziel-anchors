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
t(() => assert.equal(assessRowTsa(bad247, text247, { lateFile: good }).state, "late"));
t(() => assert.equal(assessRowTsa(bad247, text247, { lateFile: good }).tsa_id, "freetsa"));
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
  t(() => assert.equal(verifyToken(data, path.join(dir, "good.tsr"), opts), true));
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
console.log(`tsa: ${n} passed`);
