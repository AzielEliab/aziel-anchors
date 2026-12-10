// RFC 3161 helpers. A TimeStampResp is a token only when its PKIStatus is exactly Granted AND
// it verifies against a pinned CA over the exact statement bytes. Authorities are tried in order:
// freetsa.org first, then https://timestamp.sectigo.com. Plain-HTTP TSA URLs are refused.
// freetsa answers HTTP 200 with "Rejected: Error during serial number generation." when it is
// unhealthy; that body used to be saved as anchors/tsr/<n>.tsr (statements 248, 250, 251).
// Never write a response that has not passed verifyToken().
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

export const TSA_URL = "https://freetsa.org/tsr";
export const TSA_MISSING_GRACE_MS = 24 * 3600 * 1000;

// Pins fetched from Sectigo's published CRT repository. Fingerprints and source URLs: docs/tsa-pins.md.
// The root file (issuer equals subject) and the USERTrust cross-certificate share a public key.
// openssl ts -verify follows the cross-certificate, because the token's ESS cert id hashes that
// certificate, so the trust anchor on the verify command is USERTrust and the chain files are R41
// plus the cross-certificate. The leaf stays inside the token and is not pinned.
const SECTIGO_ROOT = "49:41:B0:01:B8:A9:7E:96:1B:78:17:C9:D9:E9:60:EC:4B:05:6B:FC:91:5A:8C:1A:AB:F6:EF:6B:3A:C0:46:A5";
const SECTIGO_ROOT_CROSS = "B5:3A:C1:5C:C1:AF:B6:E2:AC:06:82:8F:55:5B:B3:BF:5B:AD:8B:2B:AC:17:33:CE:4C:B7:AA:FE:72:93:56:DE";
const SECTIGO_R41 = "38:B5:2F:E7:0B:DD:E4:EC:F3:4D:77:49:8D:7C:BF:E4:8E:FD:83:29:4D:CA:04:DE:01:86:8F:77:35:D2:DB:79";
const USERTRUST_RSA = "E7:93:C9:B0:2F:D8:AA:13:E2:1C:31:22:8A:CC:B0:81:19:64:3B:74:9C:89:89:64:B1:74:6D:46:C3:D4:CB:D2";

export const TSA_AUTHORITIES = [
  {
    id: "freetsa",
    authority: "https://freetsa.org",
    url: "https://freetsa.org/tsr",
    caFile: "freetsa-cacert.pem",
    untrustedFiles: ["freetsa-tsa.crt"],
  },
  {
    id: "sectigo",
    authority: "https://timestamp.sectigo.com",
    url: "https://timestamp.sectigo.com",
    caFile: "sectigo-usertrust-rsa-ca.pem",
    untrustedFiles: ["sectigo-tsa-ca-r41.pem", "sectigo-tsa-root-r46-usertrust.pem"],
    pinChain: true,
    sameKey: ["sectigo-tsa-root-r46.pem", "sectigo-tsa-root-r46-usertrust.pem"],
    pins: [
      { file: "sectigo-tsa-root-r46.pem", sha256: SECTIGO_ROOT, source: "http://crt.sectigo.com/SectigoPublicTimeStampingRootR46.crt" },
      { file: "sectigo-tsa-root-r46-usertrust.pem", sha256: SECTIGO_ROOT_CROSS, source: "http://crt.sectigo.com/SectigoPublicTimeStampingRootR46.p7c" },
      { file: "sectigo-tsa-ca-r41.pem", sha256: SECTIGO_R41, source: "http://crt.sectigo.com/SectigoPublicTimeStampingCAR41.crt" },
      { file: "sectigo-usertrust-rsa-ca.pem", sha256: USERTRUST_RSA, source: "http://crt.usertrust.com/USERTrustRSACertificationAuthority.crt" },
    ],
  },
];

/** Parse `openssl ts -reply -text` output. Granted means that status and no other. */
export function parseReplyText(txt) {
  const status = (/Status: ([^\n.]+)/.exec(txt) || [])[1] || null;
  const description = (/Status description: (.*)/.exec(txt) || [])[1] || null;
  const trimmed = status ? status.trim() : "unparseable";
  const granted = trimmed === "Granted" && /Time stamp: /.test(txt);
  const m = /Time stamp: (.+)/.exec(txt);
  return { granted, status: status ? trimmed : "unparseable", description, gen_time: m ? m[1].trim() : null };
}

/** Status of a saved TimeStampResp file. Never throws. */
export function inspectToken(file) {
  try {
    const txt = execFileSync("openssl", ["ts", "-reply", "-in", file, "-text"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
    return parseReplyText(txt);
  } catch {
    return { granted: false, status: "unparseable", description: null, gen_time: null };
  }
}

function fingerprintSha256(file) {
  const out = execFileSync("openssl", ["x509", "-in", file, "-noout", "-fingerprint", "-sha256"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
  const m = /Fingerprint=([0-9A-Fa-f:]+)/.exec(out);
  return m ? m[1].toUpperCase() : "";
}

function pubkey(file) {
  return execFileSync("openssl", ["x509", "-in", file, "-noout", "-pubkey"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
}

function pinsOk(keysDir, auth) {
  for (const pin of auth.pins || []) {
    if (fingerprintSha256(path.join(keysDir, pin.file)) !== pin.sha256) return false;
  }
  if (auth.sameKey) {
    const [a, b] = auth.sameKey;
    if (pubkey(path.join(keysDir, a)) !== pubkey(path.join(keysDir, b))) return false;
  }
  return true;
}

function bundleUntrusted(dir, keysDir, files) {
  const out = path.join(dir, "untrusted.pem");
  const parts = files.map((f) => {
    const text = fs.readFileSync(path.join(keysDir, f), "utf8");
    return text.endsWith("\n") ? text : text + "\n";
  });
  fs.writeFileSync(out, parts.join(""));
  return out;
}

function extractPemCerts(tsrFile, dir) {
  const der = path.join(dir, "token.der");
  const pemPath = path.join(dir, "certs.pem");
  execFileSync("openssl", ["ts", "-reply", "-in", tsrFile, "-token_out", "-out", der], { stdio: "pipe" });
  execFileSync("openssl", ["pkcs7", "-inform", "DER", "-in", der, "-print_certs", "-out", pemPath], { stdio: "pipe" });
  const blocks = fs.readFileSync(pemPath, "utf8").match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
  return blocks.map((block, i) => {
    const file = path.join(dir, `cert-${i}.pem`);
    fs.writeFileSync(file, block + "\n");
    return file;
  });
}

function isEndEntity(file) {
  const text = execFileSync("openssl", ["x509", "-in", file, "-noout", "-text"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
  return !/CA:TRUE/.test(text);
}

// The token carries its own chain. ts -verify can succeed against a broad trust anchor using those
// embedded certificates, so a pinChain authority also requires the end-entity certificate to chain
// through the pinned untrusted files alone (no system trust store, no extra certificates).
function endEntityChains(dir, tsrFile, caFile, untrustedFile) {
  const ees = extractPemCerts(tsrFile, dir).filter(isEndEntity);
  if (ees.length === 0) return false;
  for (const ee of ees) {
    try {
      execFileSync("openssl", ["verify", "-no-CAfile", "-no-CApath", "-no-CAstore", "-CAfile", caFile, "-untrusted", untrustedFile, ee], { stdio: "pipe" });
      return true;
    } catch { /* try the next end-entity certificate */ }
  }
  return false;
}

function verifyAgainst(text, file, auth, keysDir) {
  const files = auth.untrustedFiles || (auth.untrustedFile ? [auth.untrustedFile] : []);
  if (!auth.caFile || files.length === 0) return false;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tsa-a-"));
  try {
    if (!pinsOk(keysDir, auth)) return false;
    const data = path.join(dir, "data.txt");
    fs.writeFileSync(data, text);
    const untrusted = bundleUntrusted(dir, keysDir, files);
    const ca = path.join(keysDir, auth.caFile);
    execFileSync("openssl", ["ts", "-verify", "-data", data, "-in", file, "-CAfile", ca, "-untrusted", untrusted], { stdio: "pipe" });
    if (auth.pinChain && !endEntityChains(dir, file, ca, untrusted)) return false;
    return true;
  } catch {
    return false;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * The pinned authority that verifies this Granted token over `text`, or null.
 * A rejected reply, a token over different bytes, and a token that only chains to some other CA are null.
 */
export function matchAuthority(text, file, { keysDir = "keys", authorities = TSA_AUTHORITIES } = {}) {
  const info = inspectToken(file);
  if (!info.granted) return null;
  for (const auth of authorities) {
    if (verifyAgainst(text, file, auth, keysDir)) return { id: auth.id, authority: auth.authority, gen_time: info.gen_time };
  }
  return null;
}

/** True only when the token is Granted and verifies over `text` with a pinned CA. */
export function verifyToken(text, file, opts = {}) {
  return matchAuthority(text, file, opts) !== null;
}

const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));

function assertHttpsTsa(url) {
  let parsed;
  try { parsed = new URL(url); } catch { throw new Error("refusing TSA URL that is not https: " + url); }
  if (parsed.protocol !== "https:") throw new Error("refusing plain-HTTP TSA " + url);
}

/**
 * Ask the ordered TSA list for a token over `text`. Each authority is retried `attempts` times
 * before the next one is tried. Writes `outPath` only when that authority's reply is Granted and
 * verifies against its pinned CA. Throws with the last reason otherwise.
 */
export async function requestToken(text, outPath, { fetchImpl = fetch, attempts = 4, delayMs = 3000, sleep = sleepMs, keysDir = "keys", url, authorities } = {}) {
  const list = authorities ?? (url ? [{ ...TSA_AUTHORITIES[0], url }] : TSA_AUTHORITIES);
  for (const auth of list) assertHttpsTsa(auth.url);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tsa-r-"));
  let reason = "no attempt";
  try {
    const data = path.join(dir, "statement.txt");
    const q = path.join(dir, "q.tsq");
    fs.writeFileSync(data, text);
    execFileSync("openssl", ["ts", "-query", "-data", data, "-sha256", "-cert", "-out", q], { stdio: "pipe" });
    const query = fs.readFileSync(q);
    for (const auth of list) {
      for (let i = 1; i <= attempts; i++) {
        try {
          const res = await fetchImpl(auth.url, { method: "POST", redirect: "error", headers: { "content-type": "application/timestamp-query" }, body: query });
          if (!res.ok) throw new Error(`${auth.id} HTTP ${res.status}`);
          const tmp = path.join(dir, "r.tsr");
          fs.writeFileSync(tmp, Buffer.from(await res.arrayBuffer()));
          const info = inspectToken(tmp);
          if (!info.granted) throw new Error(`${auth.id} reply not granted (${info.status}${info.description ? ": " + info.description : ""})`);
          if (!verifyAgainst(text, tmp, auth, keysDir)) throw new Error(`${auth.id} token does not verify against the pinned CA`);
          fs.mkdirSync(path.dirname(outPath), { recursive: true });
          fs.copyFileSync(tmp, outPath);
          return { token: outPath, gen_time: info.gen_time, attempts: i, authority: auth.authority, id: auth.id };
        } catch (err) {
          reason = String(err && err.message ? err.message : err);
          if (i < attempts) await sleep(delayMs * i);
        }
      }
    }
    throw new Error(`TSA gave no valid token after ${attempts} attempts: ${reason}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** Late-token index (anchors/tsr/late/index.json): tokens requested after the statement was written. */
export const LATE_DIR = "anchors/tsr/late";
export function readLateIndex(dir = LATE_DIR) {
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, "index.json"), "utf8"));
  } catch {
    return {};
  }
}

/**
 * Classify one witness row's RFC 3161 evidence.
 * ok: own token verifies. late: own token missing/bad but a verified late token exists.
 * bad: own token present and does not verify (and no late). missing: no token at all and past grace.
 * pending: no token yet, inside the grace window. Pure given `verify(token) -> bool`.
 */
export function classifyTsa(row, { verify, lateVerify = () => false, now = Date.now(), graceMs = TSA_MISSING_GRACE_MS } = {}) {
  const own = row.tsa && row.tsa.token ? Boolean(verify(row.tsa.token)) : null;
  if (own === true) return "ok";
  if (lateVerify()) return "late";
  if (own === false) return "bad";
  const at = Date.parse(row.statement && row.statement.observed_at);
  return Number.isFinite(at) && now - at < graceMs ? "pending" : "missing";
}

/**
 * Same classification the auditor uses. A late file counts only when it verifies over `text`.
 * 248, 250 and 251 stay "bad" until that happens; a rejected reply in the late path does not clear them.
 */
export function assessRowTsa(row, text, { lateFile = null, now, keysDir, graceMs } = {}) {
  const ownToken = row.tsa && row.tsa.token;
  const own = ownToken ? matchAuthority(text, ownToken, { keysDir }) : null;
  const late = lateFile && fs.existsSync(lateFile) ? matchAuthority(text, lateFile, { keysDir }) : null;
  const state = classifyTsa(row, {
    verify: () => Boolean(own),
    lateVerify: () => Boolean(late),
    now,
    graceMs,
  });
  const hit = state === "ok" ? own : state === "late" ? late : null;
  return { state, authority: hit ? hit.authority : null, tsa_id: hit ? hit.id : null, gen_time: hit ? hit.gen_time : null };
}
