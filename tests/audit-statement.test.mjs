// Witness freshness is part of the sealed audit statement. A stale witness is not AUDIT-PASS.
// No network. Run: node tests/audit-statement.test.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import { gateVerdict } from "../scripts/audit-verdict-gate.mjs";
import { sealedWitnessFields } from "../scripts/audit-statement.mjs";

globalThis.fetch = async (url) => {
  throw new Error("refused network " + url);
};

let n = 0;
const t = (fn) => { fn(); n++; };
const now = Date.parse("2026-12-10T12:00:00.000Z");
const iso = (ms) => new Date(ms).toISOString();

t(() => {
  const observed = iso(now - 60 * 1000);
  const sealed = sealedWitnessFields({
    latest: { statement: { n: 253, observed_at: observed, statement_hash: "ab" } },
    findings: [],
    anchorCount: 253,
    now,
  });
  assert.ok(sealed.witness_freshness, "witness_freshness is on the sealed statement");
  assert.equal(sealed.witness_freshness.witness_age_ms, 60 * 1000);
  assert.equal(sealed.witness_freshness.current_witness, true);
  assert.equal(sealed.verdict, "AUDIT-PASS");
});

t(() => {
  const sealed = sealedWitnessFields({
    latest: { statement: { n: 1 } },
    findings: [],
    anchorCount: 1,
    now,
  });
  assert.equal(sealed.witness_freshness.witness_age_ms, null);
  assert.equal(sealed.witness_freshness.current_witness, false);
  assert.equal(sealed.verdict, "AUDIT-DEGRADED");
});

t(() => {
  const sealed = sealedWitnessFields({
    latest: { statement: { n: 253, observed_at: iso(now - 8.5 * 60 * 60 * 1000) } },
    findings: [],
    anchorCount: 253,
    now,
  });
  assert.notEqual(sealed.verdict, "AUDIT-PASS");
  assert.equal(sealed.verdict, "AUDIT-DEGRADED");
  assert.equal(sealed.witness_freshness.alert, "WITNESS-STALE");
  assert.equal(sealed.witness_freshness.current_witness, false);
  assert.equal(gateVerdict(JSON.stringify({ statement: { n: 9, verdict: sealed.verdict, findings: [] } })).ok, false);
});

t(() => {
  const sealed = sealedWitnessFields({
    latest: { statement: { n: 253, observed_at: iso(now - 60 * 1000) } },
    findings: [{ n: 248, code: "AUDIT-TSA-BAD" }],
    anchorCount: 253,
    now,
  });
  assert.equal(sealed.verdict, "AUDIT-FAIL");
});

const src = fs.readFileSync("scripts/auditor.mjs", "utf8");
const seal = src.slice(src.indexOf("const statement = {"), src.indexOf("const text = canonicalize(statement)"));
t(() => assert.match(seal, /witness_freshness:\s*sealed\.witness_freshness/));
t(() => assert.match(seal, /verdict:\s*sealed\.verdict/));
t(() => assert.match(src, /sealedWitnessFields\(/));
t(() => assert.doesNotMatch(fs.readFileSync("scripts/audit-statement.mjs", "utf8"), /const observedAt = null/));

console.log(`audit-statement: ${n} passed`);
