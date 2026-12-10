// RFC 3161 helpers. A TimeStampResp is a token only when its PKIStatus is exactly Granted AND
// it verifies against a pinned CA over the exact statement bytes. Authorities are tried in order:
// freetsa.org first, then https://timestamp.sectigo.com. Plain-HTTP TSA URLs are refused.
// freetsa answers HTTP 200 with "Rejected: Error during serial number generation." when it is
// unhealthy; that body used to be saved as anchors/tsr/<n>.tsr (statements 248, 250, 251).
// Never write a response that has not passed verifyToken().
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

export const TSA_URL = "https://freetsa.org/tsr";
export const TSA_MISSING_GRACE_MS = 24 * 3600 * 1000;
/** Clock skew allowed when genTime is earlier than observed_at. Both paths use this floor. */
export const TSA_GEN_TIME_SKEW_MS = 5 * 60 * 1000;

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
    // These two files are already in keys/. Signer binding uses them; no new pins are created.
    caFile: "freetsa-cacert.pem",
    untrustedFiles: ["freetsa-tsa.crt"],
    pinChain: true,
    pins: [
      { file: "freetsa-cacert.pem", sha256: "A6:37:9E:7C:EC:C0:5F:AA:3C:BF:07:60:13:D7:45:E3:27:BB:BA:A3:8C:0B:9A:F2:24:69:D4:70:1D:18:AA:BC" },
      { file: "freetsa-tsa.crt", sha256: "32:E8:41:A9:5C:C1:16:41:01:FF:DE:41:29:8E:F2:FC:75:C1:C4:37:2E:F0:95:E8:8A:6B:BD:47:DF:B1:91:FC" },
    ],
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

/**
 * genTime comes only from the signed TSTInfo section. PKIStatusInfo free text is unsigned and is
 * printed before "TST info:", so a "Time stamp:" line there is ignored. More than one Time stamp
 * line in the TST info section is refused.
 */
export function parseTstGenTime(tstText) {
  if (!tstText || !tstText.includes("TST info:")) return null;
  const section = tstText.split("TST info:").slice(1).join("TST info:");
  const stamps = [...section.matchAll(/^Time stamp: (.+)$/gm)].map((m) => m[1].trim());
  return stamps.length === 1 ? stamps[0] : null;
}

/** Status from the reply text, genTime from the signed TSTInfo text. Granted means that status and a single TST genTime. */
export function parseReplyText(statusText, tstText = null) {
  const status = (/Status: ([^\n.]+)/.exec(statusText) || [])[1] || null;
  const description = (/Status description: (.*)/.exec(statusText) || [])[1] || null;
  const trimmed = status ? status.trim() : "unparseable";
  const gen_time = parseTstGenTime(tstText);
  const granted = trimmed === "Granted" && gen_time !== null;
  return { granted, status: status ? trimmed : "unparseable", description, gen_time };
}

/** Signed token text (`openssl ts -reply -token_out` then `-token_in -text`). Null when there is no TST. */
export function tstInfoText(file) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tsa-tst-"));
  try {
    const der = path.join(dir, "token.der");
    execFileSync("openssl", ["ts", "-reply", "-in", file, "-token_out", "-out", der], { stdio: "pipe" });
    return execFileSync("openssl", ["ts", "-reply", "-token_in", "-in", der, "-text"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
  } catch {
    return null;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** Status of a saved TimeStampResp file. Never throws. A reply with no TST info is not granted. */
export function inspectToken(file) {
  try {
    const statusText = execFileSync("openssl", ["ts", "-reply", "-in", file, "-text"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
    return parseReplyText(statusText, tstInfoText(file));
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

export function pinsOk(keysDir, auth) {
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

const IMPRINT_ALGS = { sha256: "sha256", sha384: "sha384", sha512: "sha512" };

/** Message imprint from `openssl ts -reply -text`. SHA-1 and weaker algorithms are refused. */
export function parseImprint(txt) {
  const alg = ((/Hash Algorithm:\s*(\S+)/.exec(txt) || [])[1] || "").toLowerCase();
  const nodeAlg = IMPRINT_ALGS[alg];
  if (!nodeAlg) return null;
  const idx = txt.indexOf("Message data:");
  if (idx < 0) return null;
  const chunks = [];
  for (const line of txt.slice(idx).split("\n").slice(1)) {
    if (!/^\s+[0-9a-fA-F]+\s+-/.test(line)) break;
    const body = line.slice(line.indexOf(" - ") + 3).split(/\s{2,}/)[0] || "";
    const hex = body.replace(/[^0-9a-fA-F]/g, "");
    if (!hex) break;
    chunks.push(Buffer.from(hex, "hex"));
  }
  const imprint = Buffer.concat(chunks);
  if (imprint.length !== { sha256: 32, sha384: 48, sha512: 64 }[nodeAlg]) return null;
  return { alg: nodeAlg, imprint };
}

function imprintOk(text, replyText) {
  const parsed = parseImprint(replyText);
  if (!parsed) return false;
  const digest = crypto.createHash(parsed.alg).update(Buffer.isBuffer(text) ? text : Buffer.from(text)).digest();
  return digest.equals(parsed.imprint);
}

/**
 * Canonical certificate serial (uppercase hex, no leading zeros).
 * OpenSSL cms -print writes a 0x hex form or a decimal integer. A decimal value is not hex.
 */
export function parseCmsSerial(raw) {
  const text = String(raw || "").trim();
  if (!text) return "";
  let hex;
  if (/^0x/i.test(text)) hex = text.slice(2);
  else if (/[a-f]/i.test(text)) hex = text;
  else if (/^[0-9]+$/.test(text)) hex = BigInt(text).toString(16);
  else return "";
  if (!/^[0-9a-f]+$/i.test(hex)) return "";
  return hex.replace(/^0+/i, "").toUpperCase() || "0";
}

function certSerial(file) {
  const out = execFileSync("openssl", ["x509", "-in", file, "-noout", "-serial"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
  const m = /serial=([0-9A-Fa-f]+)/i.exec(out);
  return m ? parseCmsSerial("0x" + m[1]) : "";
}

function certSha1(file) {
  const out = execFileSync("openssl", ["x509", "-in", file, "-noout", "-fingerprint", "-sha1"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
  const m = /Fingerprint=([0-9A-Fa-f:]+)/.exec(out);
  return m ? m[1].replace(/:/g, "").toUpperCase() : "";
}

function certSha256Hex(file) {
  const der = execFileSync("openssl", ["x509", "-in", file, "-outform", "DER"], { stdio: ["ignore", "pipe", "pipe"] });
  return crypto.createHash("sha256").update(der).digest("hex").toUpperCase();
}

function certHashMatches(file, ess) {
  if (ess.length === 40) return certSha1(file) === ess;
  if (ess.length === 64) return certSha256Hex(file) === ess;
  return false;
}

function certIsCa(file) {
  const text = execFileSync("openssl", ["x509", "-in", file, "-noout", "-text"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
  return /CA:TRUE/.test(text);
}

export function certHasTimeStampingEku(file) {
  try {
    const text = execFileSync("openssl", ["x509", "-in", file, "-noout", "-ext", "extendedKeyUsage"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
    return /Time Stamping/.test(text) || /1\.3\.6\.1\.5\.5\.7\.3\.8/.test(text);
  } catch {
    return false;
  }
}

export function signerIds(cmsText) {
  const sid = cmsText.split("signerInfos:")[1] || "";
  const serialM = /issuerAndSerialNumber:[\s\S]*?serialNumber:\s*(0x[0-9A-Fa-f]+|[0-9]+)/i.exec(sid);
  const essAt = sid.search(/id-smime-aa-signingCertificate/);
  let ess = "";
  if (essAt >= 0) {
    const dumps = [...sid.slice(essAt, essAt + 800).matchAll(/\[HEX DUMP\]:([0-9A-Fa-f]+)/g)].map((m) => m[1].toUpperCase());
    ess = dumps.find((h) => h.length === 40 || h.length === 64) || "";
  }
  return { serial: serialM ? parseCmsSerial(serialM[1]) : "", ess };
}

export function locateSigner(certs, ids) {
  if (!ids.serial && !ids.ess) return null;
  const hits = certs.filter((file) => {
    if (ids.serial && certSerial(file) !== ids.serial) return false;
    if (ids.ess && !certHashMatches(file, ids.ess)) return false;
    return true;
  });
  return hits.length === 1 ? hits[0] : null;
}

function extractToken(tsrFile, dir) {
  const der = path.join(dir, "token.der");
  const pemPath = path.join(dir, "certs.pem");
  execFileSync("openssl", ["ts", "-reply", "-in", tsrFile, "-token_out", "-out", der], { stdio: "pipe" });
  execFileSync("openssl", ["pkcs7", "-inform", "DER", "-in", der, "-print_certs", "-out", pemPath], { stdio: "pipe" });
  const cmsText = execFileSync("openssl", ["cms", "-cmsout", "-print", "-inform", "DER", "-in", der], { stdio: ["ignore", "pipe", "pipe"] }).toString();
  const blocks = fs.readFileSync(pemPath, "utf8").match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
  const certs = blocks.map((block, i) => {
    const file = path.join(dir, `cert-${i}.pem`);
    fs.writeFileSync(file, block + "\n");
    return file;
  });
  return { der, certs, ids: signerIds(cmsText) };
}

// The signer is the cert named by SignerInfo, not any other cert embedded beside it.
// Untrusted inputs are the pinned intermediates only. Token-embedded extras are not a chain.
// Both `openssl ts -verify` and `openssl verify` pass -attime set to this token's genTime.
// That instant is the time the TSA wrote into the token, not a clock measured here.
function signerBound(dir, tsrFile, caFile, untrustedFile, genTime) {
  const { der, certs, ids } = extractToken(tsrFile, dir);
  const signer = locateSigner(certs, ids);
  if (!signer) return false;
  if (certIsCa(signer)) return false;
  if (!certHasTimeStampingEku(signer)) return false;
  const epoch = Math.floor(genTimeMs(genTime) / 1000);
  if (!Number.isFinite(epoch)) return false;
  execFileSync("openssl", ["verify", "-purpose", "timestampsign", "-attime", String(epoch), "-no-CAfile", "-no-CApath", "-no-CAstore", "-CAfile", caFile, "-untrusted", untrustedFile, signer], { stdio: "pipe" });
  execFileSync("openssl", ["cms", "-verify", "-inform", "DER", "-in", der, "-nointern", "-noverify", "-certfile", signer, "-out", path.join(dir, "content.bin")], { stdio: "pipe" });
  return true;
}

function verifyAgainst(text, file, auth, keysDir, { queryFile = null } = {}) {
  const files = auth.untrustedFiles || (auth.untrustedFile ? [auth.untrustedFile] : []);
  if (!auth.caFile || files.length === 0) return false;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tsa-a-"));
  try {
    if (!pinsOk(keysDir, auth)) return false;
    const statusText = execFileSync("openssl", ["ts", "-reply", "-in", file, "-text"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
    const tstText = tstInfoText(file);
    const replyInfo = parseReplyText(statusText, tstText);
    if (!replyInfo.gen_time || !imprintOk(text, tstText || "")) return false;
    const data = path.join(dir, "data.txt");
    fs.writeFileSync(data, text);
    const untrusted = bundleUntrusted(dir, keysDir, files);
    const ca = path.join(keysDir, auth.caFile);
    const epoch = Math.floor(genTimeMs(replyInfo.gen_time) / 1000);
    if (!Number.isFinite(epoch)) return false;
    const args = ["ts", "-verify", "-in", file, "-CAfile", ca, "-untrusted", untrusted, "-attime", String(epoch)];
    if (queryFile) args.push("-queryfile", queryFile);
    else args.push("-data", data);
    execFileSync("openssl", args, { stdio: "pipe" });
    if (auth.pinChain && !signerBound(dir, file, ca, untrusted, replyInfo.gen_time)) return false;
    return epoch;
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
    const epoch = verifyAgainst(text, file, auth, keysDir);
    if (epoch !== false) return { id: auth.id, authority: auth.authority, gen_time: info.gen_time, attime_epoch: epoch };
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
          if (!verifyAgainst(text, tmp, auth, keysDir, { queryFile: q })) throw new Error(`${auth.id} token does not verify against the pinned CA`);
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

export function genTimeMs(genTime) {
  if (!genTime) return NaN;
  return Date.parse(String(genTime).replace(/\s+/g, " ").replace(/GMT$/, "UTC"));
}

/**
 * genTime must be at least observed_at minus skew. When graceMs is finite, it must also be no later
 * than observed_at plus that grace (the primary path). A non-finite time is refused.
 */
export function genTimeOk(observedAt, genTime, { skewMs = TSA_GEN_TIME_SKEW_MS, graceMs = Infinity } = {}) {
  const at = Date.parse(observedAt);
  const gt = genTimeMs(genTime);
  if (!Number.isFinite(at) || !Number.isFinite(gt)) return false;
  if (gt < at - skewMs) return false;
  if (Number.isFinite(graceMs) && gt > at + graceMs) return false;
  return true;
}

/** Primary path: not before observed_at minus skew, and not after observed_at plus the grace. */
export function primaryGenTimeOk(observedAt, genTime, graceMs = TSA_MISSING_GRACE_MS, skewMs = TSA_GEN_TIME_SKEW_MS) {
  return genTimeOk(observedAt, genTime, { skewMs, graceMs });
}

export function claimsAgree(claimed, verified, { requireBoth = false } = {}) {
  if (!verified) return false;
  if (requireBoth) {
    if (!claimed || typeof claimed.authority !== "string" || claimed.authority === "") return false;
    if (typeof claimed.tsa_id !== "string" || claimed.tsa_id === "") return false;
    return claimed.authority === verified.authority && claimed.tsa_id === verified.id;
  }
  if (!claimed) return true;
  if (claimed.authority != null && claimed.authority !== verified.authority) return false;
  if (claimed.tsa_id != null && claimed.tsa_id !== verified.id) return false;
  return true;
}

/**
 * Same classification the auditor uses. A late file counts only when it verifies over `text`.
 * 248, 250 and 251 stay "bad" until that happens; a rejected reply in the late path does not clear them.
 * A primary token whose genTime is after the grace is never "ok"; only anchors/tsr/late/ can be "late".
 * genTime earlier than observed_at minus the skew is refused on both paths.
 * Late index entries must carry authority and tsa_id, and both must match the pins that verified.
 */
export function assessRowTsa(row, text, { lateFile = null, lateMeta = null, now, keysDir, graceMs, genTimeGraceMs = TSA_MISSING_GRACE_MS } = {}) {
  const observedAt = row.statement && row.statement.observed_at;
  const ownToken = row.tsa && row.tsa.token;
  const own = ownToken ? matchAuthority(text, ownToken, { keysDir }) : null;
  const ownOk = Boolean(own) && claimsAgree(row.tsa, own) && primaryGenTimeOk(observedAt, own.gen_time, genTimeGraceMs);
  const late = lateFile && fs.existsSync(lateFile) ? matchAuthority(text, lateFile, { keysDir }) : null;
  const lateOk = Boolean(late) && claimsAgree(lateMeta, late, { requireBoth: true }) && genTimeOk(observedAt, late.gen_time, { graceMs: Infinity });
  const state = classifyTsa(row, {
    verify: () => ownOk,
    lateVerify: () => lateOk,
    now,
    graceMs,
  });
  const hit = state === "ok" ? own : state === "late" ? late : null;
  return { state, authority: hit ? hit.authority : null, tsa_id: hit ? hit.id : null, gen_time: hit ? hit.gen_time : null };
}
