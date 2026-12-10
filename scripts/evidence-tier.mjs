// AZRT-EVIDENCE-TIER-1.0. External corroboration is a separate result from internal consistency.
// Tiers, used only as named here:
//   signed-only          internal consistency holds (witness signature verified) and neither
//                        TSA nor Rekor corroborated
//   partial              internal consistency holds and exactly one of TSA or Rekor corroborated
//   fully-corroborated   internal consistency holds and both TSA and Rekor corroborated
//   unverified           the witness signature, statement hash, or order did not check out.
// "verified" for TSA means the RFC 3161 token verified over the statement bytes.
// "verified" for Rekor means the log entry's hash matched. unreachable is not verified.
// A late token (anchors/tsr/late/<n>.tsr, written by the open TSA guard when present)
// counts as TSA corroboration only when it verifies. This module does not fetch or save tokens.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

export function tsaStatus({ ownPresent = false, ownVerified = false, lateVerified = false } = {}) {
  if (ownVerified || lateVerified) return "verified";
  if (ownPresent) return "invalid";
  return "missing";
}

export function rekorStatus({ present = false, mismatch = false, unreachable = false } = {}) {
  if (!present) return "missing";
  if (mismatch) return "invalid";
  if (unreachable) return "unreachable";
  return "verified";
}

export function evidenceTier({ n = null, internal, tsa, rekor } = {}) {
  const consistent = internal === "consistent";
  const tsaOk = tsa === "verified";
  const rekorOk = rekor === "verified";
  let tier;
  if (!consistent) tier = "unverified";
  else if (tsaOk && rekorOk) tier = "fully-corroborated";
  else if (tsaOk || rekorOk) tier = "partial";
  else tier = "signed-only";
  return {
    n,
    tier,
    internal_consistency: consistent ? "consistent" : "inconsistent",
    corroboration: tier === "unverified" ? "none" : tier,
    fully_corroborated: tier === "fully-corroborated",
    tsa: tsa || "missing",
    rekor: rekor || "missing",
  };
}

export function rollupEvidence(rows) {
  const counts = { "signed-only": 0, partial: 0, "fully-corroborated": 0, unverified: 0 };
  const not_fully_corroborated = [];
  for (const row of rows) {
    if (!Object.prototype.hasOwnProperty.call(counts, row.tier)) throw new Error("unknown evidence tier " + row.tier);
    counts[row.tier] += 1;
    if (row.tier !== "fully-corroborated") {
      not_fully_corroborated.push({ n: row.n ?? null, tier: row.tier, tsa: row.tsa, rekor: row.rekor });
    }
  }
  const total = rows.length;
  let corroboration;
  if (total === 0) corroboration = "none";
  else if (counts["fully-corroborated"] === total) corroboration = "fully-corroborated";
  else if (counts["signed-only"] === total) corroboration = "signed-only";
  else if (counts.unverified === total) corroboration = "none";
  else corroboration = "partial";
  // A signed-only row cannot be rolled into a fully corroborated result.
  if (counts["signed-only"] > 0 && corroboration === "fully-corroborated") corroboration = "signed-only";
  const internal_consistency = total === 0
    ? "empty"
    : rows.every((row) => row.internal_consistency === "consistent")
      ? "consistent"
      : "inconsistent";
  return {
    spec: "AZRT-EVIDENCE-TIER-1.0",
    counts,
    corroboration,
    internal_consistency,
    fully_corroborated: corroboration === "fully-corroborated",
    not_fully_corroborated,
  };
}

/** Keep external corroboration independent of a live runtime mismatch. */
export function separateVerdicts(evidence, { liveConsistent = true } = {}) {
  const internal = !liveConsistent && evidence.internal_consistency !== "inconsistent"
    ? "inconsistent"
    : evidence.internal_consistency;
  return { ...evidence, internal_consistency: internal };
}

/** True only when `file` is a Granted RFC 3161 token over `text` and the pinned freetsa CA accepts it. */
export function verifyTsaToken(text, file, { keysDir = "keys" } = {}) {
  if (!file || !fs.existsSync(file)) return false;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "evidence-tsa-"));
  try {
    const data = path.join(dir, "statement.txt");
    fs.writeFileSync(data, text);
    execFileSync("openssl", [
      "ts", "-verify", "-data", data, "-in", file,
      "-CAfile", path.join(keysDir, "freetsa-cacert.pem"),
      "-untrusted", path.join(keysDir, "freetsa-tsa.crt"),
    ], { stdio: "pipe" });
    return true;
  } catch {
    return false;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
