// AZRT-WITNESS-SCHEDULE-1.0. The witness cron is every 15 minutes. GitHub runs it
// best-effort, so a gap longer than that interval is a missed schedule.
// A missed schedule is WITNESS-STALE. It is never reported as a current witness.
// The schedule line stores the gap observed at run_at. It does not store a current-witness flag.
// A later reader recomputes with evaluateRecordedRun.
import fs from "node:fs";

export const WITNESS_INTERVAL_MS = 15 * 60 * 1000;
export const WITNESS_FUTURE_SKEW_MS = 2 * 60 * 1000;
export const WITNESS_STALE = "WITNESS-STALE";
export const SCHEDULE_LOG = "anchors/schedule.jsonl";

const ISO_OFFSET = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/;

function wallMatches(value, ms) {
  const m = ISO_OFFSET.exec(value);
  if (!m) return false;
  const offset = m[8];
  let offMin = 0;
  if (offset !== "Z") {
    const sign = offset.startsWith("-") ? -1 : 1;
    offMin = sign * (Number(offset.slice(1, 3)) * 60 + Number(offset.slice(4, 6)));
  }
  const wall = new Date(ms + offMin * 60 * 1000);
  const frac = (m[7] ? m[7].slice(1) : "000").padEnd(3, "0");
  return wall.getUTCFullYear() === Number(m[1])
    && wall.getUTCMonth() + 1 === Number(m[2])
    && wall.getUTCDate() === Number(m[3])
    && wall.getUTCHours() === Number(m[4])
    && wall.getUTCMinutes() === Number(m[5])
    && wall.getUTCSeconds() === Number(m[6])
    && String(wall.getUTCMilliseconds()).padStart(3, "0") === frac;
}

/** A finite number is an instant. A string counts only as ISO 8601 with an explicit offset. */
export function parseTime(value) {
  if (value == null || value === "") return null;
  const iso = typeof value === "string" && ISO_OFFSET.test(value);
  const ms = typeof value === "number" ? value : iso ? Date.parse(value) : Number.NaN;
  return Number.isFinite(ms) && (typeof value !== "string" || wallMatches(value, ms)) ? ms : null;
}

function toIso(value) {
  if (value == null || value === "") return null;
  if (typeof value === "number") return new Date(value).toISOString();
  return value;
}

/**
 * Judge the schedule against `now`.
 * current_witness is true only when a previous run exists and the gap is within the interval.
 * A timestamp up to WITNESS_FUTURE_SKEW_MS ahead of `now` is clock skew.
 * Anything further in the future is WITNESS-STALE. `claim: "current"` does not override that.
 */
export function assessWitnessSchedule({
  previousRunAt = null,
  statementObservedAt = null,
  now,
  intervalMs = WITNESS_INTERVAL_MS,
  claim = null,
} = {}) {
  const nowMs = parseTime(now);
  if (nowMs == null) throw new Error("witness schedule requires now");
  const interval = Number(intervalMs);
  if (!Number.isFinite(interval) || interval <= 0) throw new Error("witness schedule requires intervalMs");
  const prevMs = parseTime(previousRunAt);
  const stmtMs = parseTime(statementObservedAt);
  const scheduleGapMs = prevMs == null ? null : nowMs - prevMs;
  const witnessAgeMs = stmtMs == null ? null : nowMs - stmtMs;
  const beyondSkew = (deltaMs) => deltaMs != null && deltaMs < -WITNESS_FUTURE_SKEW_MS;
  const scheduleMissed = scheduleGapMs == null || scheduleGapMs > interval || beyondSkew(scheduleGapMs) || beyondSkew(witnessAgeMs);
  const state = scheduleMissed ? "stale" : "current";
  const current_witness = state === "current";
  const statement_state = witnessAgeMs == null
    ? "unknown"
    : witnessAgeMs > interval || beyondSkew(witnessAgeMs)
      ? "stale"
      : "current";
  return {
    spec: "AZRT-WITNESS-SCHEDULE-1.0",
    evaluated_at: new Date(nowMs).toISOString(),
    interval_ms: interval,
    schedule_gap_ms: scheduleGapMs,
    witness_age_ms: witnessAgeMs,
    state,
    statement_state,
    alert: scheduleMissed ? WITNESS_STALE : null,
    current_witness,
    refused_claim: claim === "current" && !current_witness ? "current" : null,
  };
}

/** Facts for one witness run. No current_witness field: that is recomputed at read time. */
export function witnessScheduleRecord({
  previousRunAt = null,
  statementObservedAt = null,
  statementN = null,
  now,
  intervalMs = WITNESS_INTERVAL_MS,
} = {}) {
  const judged = assessWitnessSchedule({ previousRunAt, statementObservedAt, now, intervalMs });
  return {
    spec: "AZRT-WITNESS-SCHEDULE-1.0",
    run_at: judged.evaluated_at,
    previous_run_at: toIso(previousRunAt),
    statement_n: statementN,
    statement_observed_at: toIso(statementObservedAt),
    schedule_gap_ms: judged.schedule_gap_ms,
    witness_age_ms: judged.witness_age_ms,
    interval_ms: judged.interval_ms,
    alert: judged.alert,
  };
}

/**
 * Re-read a schedule line at `now`.
 * A line that arrived after a missed schedule stays stale until a later line records a gap
 * inside the interval. A line whose run_at is itself older than the interval is stale
 * even when that line's alert was empty.
 */
export function evaluateRecordedRun(record, now, { claim = null, statementObservedAt } = {}) {
  const since = assessWitnessSchedule({
    previousRunAt: record && record.run_at,
    statementObservedAt: statementObservedAt !== undefined ? statementObservedAt : record && record.statement_observed_at,
    now,
    intervalMs: (record && record.interval_ms) || WITNESS_INTERVAL_MS,
    claim,
  });
  const arrivedLate = Boolean(record && record.alert === WITNESS_STALE);
  if (!arrivedLate || since.state === "stale") {
    if (arrivedLate && since.state === "stale") return { ...since, reason: "schedule gap exceeded the interval" };
    return since;
  }
  return {
    ...since,
    state: "stale",
    alert: WITNESS_STALE,
    current_witness: false,
    schedule_gap_ms: record.schedule_gap_ms,
    refused_claim: claim === "current" ? "current" : null,
    reason: "last recorded run arrived after a missed schedule",
  };
}

export function freshnessForAudit({ scheduleRecord = null, statementObservedAt = null, now, claim = null } = {}) {
  if (scheduleRecord && scheduleRecord.run_at) {
    return evaluateRecordedRun(scheduleRecord, now, { claim, statementObservedAt });
  }
  return assessWitnessSchedule({ previousRunAt: null, statementObservedAt, now, claim });
}

export function readLastScheduleRecord(path = SCHEDULE_LOG, deps = {}) {
  const existsSync = deps.existsSync || fs.existsSync;
  const readFileSync = deps.readFileSync || fs.readFileSync;
  try {
    if (!existsSync(path)) return null;
    const lines = readFileSync(path, "utf8").split("\n").filter((line) => line.trim());
    if (!lines.length) return null;
    return JSON.parse(lines[lines.length - 1]);
  } catch {
    return null;
  }
}

export function appendScheduleRecord(path, record) {
  fs.appendFileSync(path, JSON.stringify(record) + "\n");
}
