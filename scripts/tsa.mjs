// RFC 3161 helpers (freetsa.org). A TimeStampResp is only a token when its PKIStatus is Granted AND
// it verifies against the pinned CA over the exact statement bytes. freetsa answers with HTTP 200 and
// a "Rejected: Error during serial number generation." body when it is unhealthy; that body used to be
// saved as anchors/tsr/<n>.tsr and logged as a token (statements 248, 250, 251), which made every
// later audit AUDIT-TSA-BAD. Never write a response that has not passed verifyToken().
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

export const TSA_URL = "https://freetsa.org/tsr";
export const TSA_MISSING_GRACE_MS = 24 * 3600 * 1000;

/** Parse `openssl ts -reply -text` output. */
export function parseReplyText(txt) {
  const status = (/Status: ([^\n.]+)/.exec(txt) || [])[1] || null;
  const description = (/Status description: (.*)/.exec(txt) || [])[1] || null;
  const granted = status !== null && /^Granted/.test(status.trim()) && /Time stamp: /.test(txt);
  const m = /Time stamp: (.+)/.exec(txt);
  return { granted, status: status ? status.trim() : "unparseable", description, gen_time: m ? m[1].trim() : null };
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

/** True only when the token is Granted and verifies over `text` with the pinned freetsa CA. */
export function verifyToken(text, file, { keysDir = "keys" } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tsa-v-"));
  try {
    const data = path.join(dir, "data.txt");
    fs.writeFileSync(data, text);
    execFileSync("openssl", ["ts", "-verify", "-data", data, "-in", file, "-CAfile", path.join(keysDir, "freetsa-cacert.pem"), "-untrusted", path.join(keysDir, "freetsa-tsa.crt")], { stdio: "pipe" });
    return true;
  } catch {
    return false;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Ask the TSA for a token over `text` and keep it only when it is Granted and verifies.
 * Retries with backoff. Writes `outPath` only on success. Throws with the last reason otherwise.
 */
export async function requestToken(text, outPath, { fetchImpl = fetch, attempts = 4, delayMs = 3000, sleep = sleepMs, keysDir = "keys", url = TSA_URL } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tsa-r-"));
  let reason = "no attempt";
  try {
    const data = path.join(dir, "statement.txt");
    const q = path.join(dir, "q.tsq");
    fs.writeFileSync(data, text);
    execFileSync("openssl", ["ts", "-query", "-data", data, "-sha256", "-cert", "-out", q]);
    for (let i = 1; i <= attempts; i++) {
      try {
        const res = await fetchImpl(url, { method: "POST", headers: { "content-type": "application/timestamp-query" }, body: fs.readFileSync(q) });
        if (!res.ok) throw new Error("freetsa HTTP " + res.status);
        const tmp = path.join(dir, "r.tsr");
        fs.writeFileSync(tmp, Buffer.from(await res.arrayBuffer()));
        const info = inspectToken(tmp);
        if (!info.granted) throw new Error(`freetsa reply not granted (${info.status}${info.description ? ": " + info.description : ""})`);
        if (!verifyToken(text, tmp, { keysDir })) throw new Error("freetsa token does not verify against the pinned CA");
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.copyFileSync(tmp, outPath);
        return { token: outPath, gen_time: info.gen_time, attempts: i };
      } catch (err) {
        reason = String(err && err.message ? err.message : err);
        if (i < attempts) await sleep(delayMs * i);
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
