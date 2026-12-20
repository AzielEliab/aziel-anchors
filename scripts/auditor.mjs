// AZRT-AUDITOR-1.0. A separate job with a separate key (AUDITOR_ED25519_PKCS8).
// Re-verifies the whole witness log (signatures, order, RFC 3161 tokens, Rekor entries), then
// checks that the live runtime still holds every head of the newest statement (append-only),
// and seals its own chained, signed check receipt in audits/log.jsonl. Never writes the runtime.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { LATE_DIR, assessRowTsa, readLateIndex } from "./tsa.mjs";
import { parseTime } from "./witness-freshness.mjs";
import { RUNTIME, ZERO, canonicalize, sha256, loadKey, sign, verify, readJsonl, getJson, keyFor } from "./lib.mjs";
import { sealedWitnessFields } from "./audit-statement.mjs";
import { loadPinnedRekorKey, verifyRekorEntry } from "./rekor-verify.mjs";

export async function runAuditor({ cwd = process.cwd(), now, fetchImpl } = {}) {
  // The audit clock must be an ISO timestamp with an explicit zone. Anything else (missing, empty,
  // whitespace, a number, a Date object, a bare date, or an unparseable string) is refused before
  // the working directory or fetch is touched and before any receipt is sealed.
  if (typeof now !== "string" || now.trim() === "" || parseTime(now) == null) throw new Error("audit clock must be an ISO timestamp");
  const previousCwd = process.cwd();
  const previousFetch = globalThis.fetch;
  process.chdir(cwd);
  if (fetchImpl) globalThis.fetch = fetchImpl;
  try {
    return await sealAudit(now);
  } finally {
    globalThis.fetch = previousFetch;
    process.chdir(previousCwd);
  }
}

async function sealAudit(now) {
const pinnedWitness = fs.readFileSync("keys/witness.pub", "utf8").trim();
const pinnedAuditor = fs.readFileSync("keys/auditor.pub", "utf8").trim();
// Resolve beside this script so copied fixtures that run the auditor still find the pinned key.
const pinnedRekor = loadPinnedRekorKey(new URL("../keys/rekor.pub", import.meta.url));
const { key, pub } = loadKey("AUDITOR_ED25519_PKCS8");
if (pub !== pinnedAuditor) throw new Error("auditor secret does not match keys/auditor.pub");
if (!pinnedWitness) throw new Error("keys/witness.pub is empty");

const anchors = readJsonl("anchors/log.jsonl");
const findings = [];
let prev = ZERO;
let tsaOk = 0, rekorOk = 0;
const tsaLate = [];
const tsaIssuers = [];
const lateIndex = readLateIndex();
for (const row of anchors) {
  const text = canonicalize(row.statement);
  const n = row.statement.n;
  if (sha256(text) !== row.statement_hash) findings.push({ n, code: "ANCHOR-MISMATCH", what: "statement hash" });
  if (row.statement.prev_statement_hash !== prev) findings.push({ n, code: "ANCHOR-ORDER-BREAK" });
  const wk = keyFor("witness", n);
  if (row.public_key !== wk || !verify(wk, text, row.sig)) findings.push({ n, code: "ANCHOR-SIG-BAD" });
  const lateMeta = lateIndex[n] || null;
  const lateFile = lateMeta ? `${LATE_DIR}/${n}.tsr` : null;
  // A late file counts only when it verifies over this statement. 248, 250 and 251 stay
  // AUDIT-TSA-BAD while their saved replies are rejected and no late token verifies.
  const assessed = assessRowTsa(row, text, { lateFile, lateMeta });
  if (assessed.state === "ok" || assessed.state === "late") {
    tsaOk++;
    tsaIssuers.push({ n, authority: assessed.authority, tsa_id: assessed.tsa_id, late: assessed.state === "late" });
    if (assessed.state === "late") tsaLate.push(n);
  } else if (assessed.state === "bad") findings.push({ n, code: "AUDIT-TSA-BAD" });
  else if (assessed.state === "missing") findings.push({ n, code: "AUDIT-TSA-MISSING" });
  if (row.rekor && row.rekor.uuid) {
    try {
      const j = await getJson(`https://rekor.sigstore.dev/api/v1/log/entries/${row.rekor.uuid}`);
      const entry = j[row.rekor.uuid] || j[Object.keys(j)[0]];
      // AUD-141: body hash plus SET, logID, logIndex, RFC 6962 inclusion proof and signed
      // checkpoint, all against the pinned Rekor key. Any failure is a finding (fail closed).
      try {
        verifyRekorEntry(
          entry,
          { statementHash: sha256(text), logIndex: row.rekor.log_index, uuid: row.rekor.uuid },
          pinnedRekor,
        );
        rekorOk++;
      } catch (verr) {
        findings.push({ n, code: "AUDIT-REKOR-MISMATCH", detail: String(verr.code || verr.message).slice(0, 80) });
      }
    } catch (err) {
      findings.push({ n, code: "AUDIT-REKOR-UNREACHABLE", detail: String(err.message).slice(0, 80) });
    }
  }
  prev = row.statement_hash;
}
// Live append-only check against the runtime (read-only GETs).
const latest = anchors[anchors.length - 1];
const live = [];
if (latest) {
  for (const head of latest.statement.heads.chains || []) {
    if (!head.seq || !head.h) continue;
    try {
      const r = await fetch(`${RUNTIME}/v1/anchor/row?c=${encodeURIComponent(head.c)}&seq=${head.seq}`);
      const j = await r.json();
      const ok = j.hash === head.h;
      live.push({ c: head.c, seq: head.seq, ok });
      if (!ok) findings.push({ n: latest.statement.n, code: "ANCHOR-MISMATCH", chain: head.c, seq: head.seq });
    } catch (err) {
      live.push({ c: head.c, seq: head.seq, ok: false, error: "unreachable" });
      findings.push({ code: "AUDIT-RUNTIME-UNREACHABLE", chain: head.c });
    }
  }
  for (const name of ["aznews", "4dmap"]) {
    const a = latest.statement.heads.stores && latest.statement.heads.stores[name];
    if (!a || !a.n) continue;
    try {
      const j = await getJson(`${RUNTIME}/v1/${name}/checkpoints?after=${a.n - 1}`);
      const cp = (j.checkpoints || []).find((x) => x.n === a.n);
      const ok = Boolean(cp && cp.cp_hash === a.cp_hash);
      live.push({ c: name, cp_n: a.n, ok });
      if (!ok) findings.push({ code: "ANCHOR-MISMATCH", store: name, cp_n: a.n });
    } catch {
      findings.push({ code: "AUDIT-RUNTIME-UNREACHABLE", store: name });
    }
  }
}
const audits = readJsonl("audits/log.jsonl");
const lastAudit = audits[audits.length - 1];
const sealed = sealedWitnessFields({
  latest,
  findings,
  anchorCount: anchors.length,
  now,
});
const statement = {
  spec: "AZRT-AUDITOR-1.0",
  n: audits.length + 1,
  prev_audit_hash: lastAudit ? lastAudit.statement_hash : ZERO,
  audited_at: sealed.audited_at,
  witness_entries: sealed.anchorCount,
  witness_head: latest ? { n: latest.statement.n, statement_hash: latest.statement_hash } : null,
  tsa_verified: tsaOk,
  tsa_issuers: tsaIssuers,
  ...(tsaLate.length ? { tsa_late: tsaLate } : {}),
  rekor_verified: rekorOk,
  live_checks: live,
  findings,
  verdict: sealed.verdict,
  witness_freshness: sealed.witness_freshness,
  auditor: { repo: "AzielEliab/aziel-anchors", run_id: process.env.GITHUB_RUN_ID || null, key: "keys/auditor.pub" },
};
const text = canonicalize(statement);
fs.appendFileSync("audits/log.jsonl", JSON.stringify({ statement, statement_hash: sha256(text), public_key: pub, sig: sign(key, text) }) + "\n");
const issuerCounts = {};
for (const item of tsaIssuers) issuerCounts[item.tsa_id] = (issuerCounts[item.tsa_id] || 0) + 1;
console.log(statement.verdict, "tsa_issuers", JSON.stringify(issuerCounts), JSON.stringify(findings).slice(0, 400));
  return statement;
}

// Compare real paths on both sides. Node resolves import.meta.url through symlinks, but
// process.argv[1] keeps the path as invoked, so a symlinked launch (bin shim, linked checkout)
// used to look like an import and exit 0 without sealing a receipt.
export function isDirectRun(arg = process.argv[1], moduleUrl = import.meta.url) {
  if (!arg) return false;
  const self = fileURLToPath(moduleUrl);
  try {
    return fs.realpathSync(path.resolve(arg)) === fs.realpathSync(self);
  } catch {
    return path.resolve(arg) === path.resolve(self);
  }
}

if (isDirectRun()) {
  // The process clock is the only clock. An environment variable does not move it.
  await runAuditor({ now: new Date().toISOString() });
}
