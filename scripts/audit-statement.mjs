// Fields the auditor seals for witness age. A stale or future-skewed witness is
// AUDIT-DEGRADED, not AUDIT-PASS. This module does not fetch and does not read a TSA.
import { freshnessForAudit } from "./witness-freshness.mjs";

export function observedAtOf(latest) {
  if (!latest || !latest.statement) return null;
  const at = latest.statement.observed_at;
  return at == null || at === "" ? null : at;
}

/** Verdict for one audit. Findings stay AUDIT-FAIL. A stale witness is AUDIT-DEGRADED. */
export function auditVerdict({ anchorCount = 0, findings = [], witness_freshness } = {}) {
  if (anchorCount === 0) return "AUDIT-EMPTY";
  if (findings.length) return "AUDIT-FAIL";
  if (!witness_freshness || witness_freshness.current_witness !== true || witness_freshness.alert) return "AUDIT-DEGRADED";
  return "AUDIT-PASS";
}

/**
 * Freshness and verdict sealed onto the audit statement.
 * `observed_at` is taken from the newest witness statement. A forced null drops the age.
 */
export function sealedWitnessFields({ latest, findings = [], anchorCount = 0, now } = {}) {
  if (typeof now !== "string") throw new Error("audit clock must be an ISO timestamp");
  const auditedAt = now;
  const observedAt = observedAtOf(latest);
  const witness_freshness = freshnessForAudit({
    scheduleRecord: observedAt ? { run_at: observedAt, statement_observed_at: observedAt, alert: null } : null,
    statementObservedAt: observedAt,
    now: auditedAt,
  });
  return {
    audited_at: auditedAt,
    anchorCount,
    witness_freshness,
    verdict: auditVerdict({ anchorCount, findings, witness_freshness }),
  };
}
