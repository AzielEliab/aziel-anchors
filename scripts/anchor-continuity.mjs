// AZRT-ANCHOR-DEGRADED-1.0. The receipt-key guard stays fail-closed: a mismatch appends
// no witness statement. The halt writes an outage record so the gap is explicit.
// This module does not generate a key and does not append anchors/log.jsonl.
import { assessWitnessSchedule } from "./witness-freshness.mjs";

export const DEGRADED_LOG = "anchors/degraded.jsonl";

export function continuityDecision(alert, { now, previousRunAt = null, statementObservedAt = null } = {}) {
  if (!alert) return { halt: false, appendStatement: true, degraded: null };
  const freshness = assessWitnessSchedule({ previousRunAt, statementObservedAt, now });
  return {
    halt: true,
    appendStatement: false,
    degraded: {
      spec: "AZRT-ANCHOR-DEGRADED-1.0",
      recorded_at: freshness.evaluated_at,
      code: alert.code,
      from: alert.from ?? null,
      to: alert.to ?? null,
      anchoring: "halted",
      assurance: "blocked",
      outage: true,
      record: "unsigned record",
      evidence: false,
      statement_appended: false,
      witness_age_ms: freshness.witness_age_ms,
      schedule_state: freshness.state,
      schedule_alert: freshness.alert,
      // A halted run is not a current witness, including when the cron gap itself was inside the interval.
      current_witness: false,
      recovery: "Anchoring stays halted until the runtime publishes a well-formed receipt_key or lists the previous key_id in receipt_key.retired. anchors/log.jsonl is not appended. This repo does not generate a replacement key. The next witness run resumes only when the guard returns no alert.",
    },
  };
}
