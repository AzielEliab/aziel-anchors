// SEC-013. A missed */15 schedule is WITNESS-STALE and is not a current witness.
// Run: node tests/witness-freshness.test.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { sealedWitnessFields } from "../scripts/audit-statement.mjs";
import {
  WITNESS_FUTURE_SKEW_MS,
  WITNESS_INTERVAL_MS,
  WITNESS_STALE,
  assessWitnessSchedule,
  parseTime,
  appendScheduleRecord,
  evaluateRecordedRun,
  freshnessForAudit,
  readLastScheduleRecord,
  witnessScheduleRecord,
} from "../scripts/witness-freshness.mjs";

globalThis.fetch = async (url) => {
  throw new Error("refused network " + url);
};

let n = 0;
const t = (fn) => { fn(); n++; };
const HOUR = 60 * 60 * 1000;
const now = Date.parse("2026-12-09T18:07:59.410Z");
const iso = (ms) => new Date(ms).toISOString();

t(() => assert.equal(WITNESS_INTERVAL_MS, 15 * 60 * 1000));
t(() => assert.equal(WITNESS_FUTURE_SKEW_MS, 2 * 60 * 1000));
t(() => assert.match(fs.readFileSync(".github/workflows/witness.yml", "utf8"), /cron:\s*"\*\/15 \* \* \* \*"/));

// Measured schedule gaps from 2026-12-01 through 2026-12-09: median 8.5 h, max 26.1 h.
for (const hours of [8.5, 26.1]) {
  const judged = assessWitnessSchedule({
    previousRunAt: iso(now - hours * HOUR),
    statementObservedAt: iso(now - hours * HOUR),
    now,
    claim: "current",
  });
  t(() => assert.equal(judged.state, "stale", hours));
  t(() => assert.equal(judged.alert, WITNESS_STALE, hours));
  t(() => assert.equal(judged.current_witness, false, hours));
  t(() => assert.equal(judged.refused_claim, "current", hours));
  t(() => assert.ok(judged.witness_age_ms > WITNESS_INTERVAL_MS, hours));
  t(() => assert.equal(judged.statement_state, "stale", hours));
}

t(() => {
  const onTime = assessWitnessSchedule({
    previousRunAt: iso(now - 10 * 60 * 1000),
    statementObservedAt: iso(now - 10 * 60 * 1000),
    now,
  });
  assert.equal(onTime.state, "current");
  assert.equal(onTime.alert, null);
  assert.equal(onTime.current_witness, true);
  assert.equal(onTime.refused_claim, null);
  assert.equal(onTime.statement_state, "current");
});

// Exactly one interval is still the schedule. One millisecond past it is a miss.
t(() => assert.equal(assessWitnessSchedule({
  previousRunAt: iso(now - WITNESS_INTERVAL_MS),
  statementObservedAt: iso(now),
  now,
}).state, "current"));
t(() => assert.equal(assessWitnessSchedule({
  previousRunAt: iso(now - WITNESS_INTERVAL_MS - 1),
  statementObservedAt: iso(now),
  now,
  claim: "current",
}).current_witness, false));

// No recorded prior run cannot be called a current witness. The statement age is still exposed.
t(() => {
  const unknown = assessWitnessSchedule({
    previousRunAt: null,
    statementObservedAt: iso(now - 5 * HOUR),
    now,
    claim: "current",
  });
  assert.equal(unknown.state, "stale");
  assert.equal(unknown.alert, WITNESS_STALE);
  assert.equal(unknown.current_witness, false);
  assert.equal(unknown.refused_claim, "current");
  assert.equal(unknown.witness_age_ms, 5 * HOUR);
  assert.equal(unknown.statement_state, "stale");
});

// An on-time run still exposes an older statement. The schedule and the statement age are separate.
t(() => {
  const split = assessWitnessSchedule({
    previousRunAt: iso(now - 10 * 60 * 1000),
    statementObservedAt: iso(now - 5 * HOUR),
    now,
  });
  assert.equal(split.state, "current");
  assert.equal(split.current_witness, true);
  assert.equal(split.statement_state, "stale");
  assert.equal(split.witness_age_ms, 5 * HOUR);
});

// A run that arrives 8.5 h late records the miss and does not store a current-witness flag.
// Reading it a minute later still refuses a current claim. A later on-time run can clear it.
t(() => {
  const rec = witnessScheduleRecord({
    previousRunAt: iso(now - 8.5 * HOUR),
    statementObservedAt: iso(now),
    statementN: 253,
    now: iso(now),
  });
  assert.equal(rec.alert, WITNESS_STALE);
  assert.equal(Object.hasOwn(rec, "current_witness"), false);
  assert.equal(Object.hasOwn(rec, "state"), false);
  assert.doesNotMatch(JSON.stringify(rec), /current_witness/);
  const reread = evaluateRecordedRun(rec, now + 60 * 1000, { claim: "current" });
  assert.equal(reread.state, "stale");
  assert.equal(reread.alert, WITNESS_STALE);
  assert.equal(reread.current_witness, false);
  assert.equal(reread.refused_claim, "current");

  const follow = witnessScheduleRecord({
    previousRunAt: rec.run_at,
    statementObservedAt: rec.statement_observed_at,
    statementN: 253,
    now: iso(now + 10 * 60 * 1000),
  });
  assert.equal(follow.alert, null);
  const live = evaluateRecordedRun(follow, Date.parse(follow.run_at) + 1000);
  assert.equal(live.current_witness, true);
  assert.equal(live.state, "current");
  const aged = evaluateRecordedRun(follow, Date.parse(follow.run_at) + 8.5 * HOUR, { claim: "current" });
  assert.equal(aged.current_witness, false);
  assert.equal(aged.state, "stale");
  assert.equal(aged.alert, WITNESS_STALE);
});

t(() => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sched-"));
  const file = path.join(dir, "schedule.jsonl");
  assert.equal(readLastScheduleRecord(file), null);
  const first = witnessScheduleRecord({ previousRunAt: null, statementObservedAt: iso(now), statementN: 1, now: iso(now) });
  const second = witnessScheduleRecord({ previousRunAt: iso(now), statementObservedAt: iso(now), statementN: 1, now: iso(now + 60 * 1000) });
  appendScheduleRecord(file, first);
  appendScheduleRecord(file, second);
  assert.equal(readLastScheduleRecord(file).run_at, second.run_at);
  const lines = fs.readFileSync(file, "utf8").trim().split("\n");
  assert.equal(lines.length, 2);
  assert.equal(JSON.parse(lines[0]).run_at, first.run_at);
});

t(() => {
  const missed = witnessScheduleRecord({
    previousRunAt: iso(now - 26.1 * HOUR),
    statementObservedAt: iso(now - 26.1 * HOUR),
    statementN: 253,
    now: iso(now),
  });
  const published = freshnessForAudit({ scheduleRecord: missed, statementObservedAt: iso(now - 26.1 * HOUR), now, claim: "current" });
  assert.equal(published.current_witness, false);
  assert.equal(published.alert, WITNESS_STALE);
  const absent = freshnessForAudit({ scheduleRecord: null, statementObservedAt: iso(now - 8.5 * HOUR), now });
  assert.equal(absent.current_witness, false);
  assert.equal(absent.alert, WITNESS_STALE);
  assert.equal(absent.witness_age_ms, 8.5 * HOUR);
});

// Exactly two minutes ahead is allowed skew. One millisecond further is WITNESS-STALE.
t(() => {
  const atSkew = assessWitnessSchedule({
    previousRunAt: iso(now + WITNESS_FUTURE_SKEW_MS),
    statementObservedAt: iso(now + WITNESS_FUTURE_SKEW_MS),
    now,
    claim: "current",
  });
  assert.equal(atSkew.witness_age_ms, -WITNESS_FUTURE_SKEW_MS);
  assert.equal(atSkew.current_witness, true);
  assert.equal(atSkew.alert, null);
  assert.equal(atSkew.statement_state, "current");
});
t(() => {
  const pastSkew = assessWitnessSchedule({
    previousRunAt: iso(now + WITNESS_FUTURE_SKEW_MS + 1),
    statementObservedAt: iso(now + WITNESS_FUTURE_SKEW_MS + 1),
    now,
    claim: "current",
  });
  assert.ok(pastSkew.witness_age_ms < -WITNESS_FUTURE_SKEW_MS);
  assert.equal(pastSkew.state, "stale");
  assert.equal(pastSkew.statement_state, "stale");
  assert.equal(pastSkew.alert, WITNESS_STALE);
  assert.equal(pastSkew.current_witness, false);
  assert.equal(pastSkew.refused_claim, "current");
});
t(() => {
  const futureStatement = assessWitnessSchedule({
    previousRunAt: iso(now - 60 * 1000),
    statementObservedAt: iso(now + WITNESS_FUTURE_SKEW_MS + 1),
    now,
    claim: "current",
  });
  assert.equal(futureStatement.current_witness, false);
  assert.equal(futureStatement.alert, WITNESS_STALE);
  assert.equal(futureStatement.statement_state, "stale");
});

const auditor = fs.readFileSync("scripts/auditor.mjs", "utf8");
t(() => assert.match(auditor, /witness_freshness:\s*sealed\.witness_freshness/));
t(() => assert.match(auditor, /sealedWitnessFields\(/));

const witness = fs.readFileSync("scripts/witness.mjs", "utf8");
const witnessYml = fs.readFileSync(".github/workflows/witness.yml", "utf8");
t(() => assert.doesNotMatch(witness, /appendScheduleRecord|noteSchedule|schedule\.jsonl/));
t(() => assert.doesNotMatch(witnessYml, /witness schedule:/));
t(() => assert.match(witnessYml, /git diff --cached --quiet && exit 0/));
t(() => {
  const fromStatement = freshnessForAudit({
    scheduleRecord: { run_at: iso(now - 8.5 * HOUR), statement_observed_at: iso(now - 8.5 * HOUR), alert: null },
    statementObservedAt: iso(now - 8.5 * HOUR),
    now,
    claim: "current",
  });
  assert.equal(fromStatement.current_witness, false);
  assert.equal(fromStatement.alert, WITNESS_STALE);
  assert.equal(fromStatement.refused_claim, "current");
  assert.equal(fromStatement.witness_age_ms, 8.5 * HOUR);
});

const clock = iso(now);
for (const bad of ["not-a-timestamp", "2026-13-45", NaN, {}, [], true, "2026-12-10", "2026-12-10T12:00:00", "2026-02-31T00:00:00.000Z"]) {
  t(() => {
    assert.equal(parseTime(bad), null);
    const sealed = sealedWitnessFields({
      latest: { statement: { n: 1, observed_at: bad } },
      findings: [],
      anchorCount: 1,
      now: clock,
    });
    assert.equal(sealed.verdict, "AUDIT-DEGRADED");
    assert.equal(sealed.witness_freshness.alert, "WITNESS-STALE");
    assert.equal(sealed.witness_freshness.current_witness, false);
    assert.equal(Object.is(sealed.witness_freshness.witness_age_ms, null) || sealed.witness_freshness.schedule_gap_ms == null, true);
  });
}
t(() => assert.equal(parseTime("2026-12-10T12:00:00.000Z"), Date.parse("2026-12-10T12:00:00.000Z")));
t(() => assert.equal(parseTime("2026-12-10T07:00:00.000-05:00"), Date.parse("2026-12-10T07:00:00.000-05:00")));

console.log(`witness-freshness: ${n} passed`);
