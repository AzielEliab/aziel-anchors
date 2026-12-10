// SEC-014. A receipt-key mismatch still blocks anchoring, and the halt records an outage.
// Run: node tests/anchor-continuity.test.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import { continuityDecision } from "../scripts/anchor-continuity.mjs";

let n = 0;
const t = (fn) => { fn(); n++; };
const NOW = "2026-12-10T00:00:00.000Z";
const PREV = "2026-12-09T18:07:59.410Z";

for (const code of ["RECEIPT-KEY-DROPPED", "RECEIPT-KEY-CHANGED-UNRETIRED", "RECEIPT-KEY-MALFORMED"]) {
  const decision = continuityDecision(
    { code, from: "ed25519:" + "a".repeat(64), to: null },
    { now: NOW, previousRunAt: PREV, statementObservedAt: PREV },
  );
  t(() => assert.equal(decision.halt, true, code));
  t(() => assert.equal(decision.appendStatement, false, code));
  t(() => assert.equal(decision.degraded.outage, true, code));
  t(() => assert.equal(decision.degraded.record, "unsigned record", code));
  t(() => assert.equal(decision.degraded.evidence, false, code));
  t(() => assert.equal(decision.degraded.anchoring, "halted", code));
  t(() => assert.equal(decision.degraded.assurance, "blocked", code));
  t(() => assert.equal(decision.degraded.statement_appended, false, code));
  t(() => assert.equal(decision.degraded.current_witness, false, code));
  t(() => assert.equal(decision.degraded.code, code));
  t(() => assert.equal(decision.degraded.spec, "AZRT-ANCHOR-DEGRADED-1.0"));
  t(() => assert.equal(decision.degraded.statement_hash, undefined, code));
  t(() => assert.match(decision.degraded.recovery, /does not generate a replacement key/));
  t(() => assert.equal(decision.degraded.schedule_state, "stale", code));
  t(() => assert.equal(decision.degraded.schedule_alert, "WITNESS-STALE", code));
}

t(() => {
  const open = continuityDecision(null, { now: NOW });
  assert.equal(open.halt, false);
  assert.equal(open.appendStatement, true);
  assert.equal(open.degraded, null);
});

// A cron gap inside the interval does not make the halted assurance a current witness.
t(() => {
  const recent = new Date(Date.parse(NOW) - 5 * 60 * 1000).toISOString();
  const decision = continuityDecision(
    { code: "RECEIPT-KEY-DROPPED", from: "ed25519:" + "a".repeat(64), to: null },
    { now: NOW, previousRunAt: recent, statementObservedAt: recent },
  );
  assert.equal(decision.degraded.schedule_state, "current");
  assert.equal(decision.degraded.current_witness, false);
  assert.equal(decision.degraded.outage, true);
  assert.equal(decision.appendStatement, false);
});

const witness = fs.readFileSync("scripts/witness.mjs", "utf8");
const haltAt = witness.indexOf("fs.appendFileSync(DEGRADED_LOG");
const logAt = witness.indexOf("fs.appendFileSync(LOG");
t(() => assert.ok(haltAt !== -1 && logAt !== -1 && haltAt < logAt));
t(() => assert.match(fs.readFileSync("scripts/anchor-continuity.mjs", "utf8"), /anchors\/degraded\.jsonl/));
t(() => assert.match(witness, /throw new Error\(keyAlert\.code\)/));
t(() => assert.match(witness, /continuityDecision/));

const workflow = fs.readFileSync(".github/workflows/witness.yml", "utf8");
t(() => assert.match(workflow, /if: failure\(\)/));
t(() => assert.match(workflow, /anchors\/degraded\.jsonl/));
t(() => assert.match(workflow, /exit 1/));

console.log(`anchor-continuity: ${n} passed`);
