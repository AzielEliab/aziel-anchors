// SEC-018 / SEC-022. Missing or invalid TSA/Rekor evidence selects signed-only, partial,
// or fully-corroborated. A signed-only row is never fully corroborated.
// Internal consistency stays a separate field from that tier.
// Rejected-token saving and AUDIT-TSA-MISSING are aziel-anchors #6; this test does not cover them.
// Run: node tests/evidence-tier.test.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import { canonicalize, readJsonl } from "../scripts/lib.mjs";
import {
  evidenceTier,
  rekorStatus,
  rollupEvidence,
  separateVerdicts,
  tsaStatus,
  verifyTsaToken,
} from "../scripts/evidence-tier.mjs";

let n = 0;
const t = (fn) => { fn(); n++; };
const row = (internal, tsa, rekor, id = 1) => evidenceTier({ n: id, internal, tsa, rekor });

const cases = [
  ["consistent", "missing", "missing", "signed-only"],
  ["consistent", "invalid", "missing", "signed-only"],
  ["consistent", "missing", "invalid", "signed-only"],
  ["consistent", "invalid", "invalid", "signed-only"],
  ["consistent", "missing", "unreachable", "signed-only"],
  ["consistent", "invalid", "unreachable", "signed-only"],
  ["consistent", "verified", "missing", "partial"],
  ["consistent", "missing", "verified", "partial"],
  ["consistent", "invalid", "verified", "partial"],
  ["consistent", "verified", "invalid", "partial"],
  ["consistent", "verified", "unreachable", "partial"],
  ["consistent", "verified", "verified", "fully-corroborated"],
  ["inconsistent", "verified", "verified", "unverified"],
  ["inconsistent", "missing", "missing", "unverified"],
];
for (const [internal, tsa, rekor, tier] of cases) {
  const got = row(internal, tsa, rekor);
  t(() => assert.equal(got.tier, tier, `${internal}/${tsa}/${rekor}`));
  t(() => assert.equal(got.fully_corroborated, tier === "fully-corroborated", tier));
  t(() => assert.equal(got.corroboration, tier === "unverified" ? "none" : tier, tier));
  if (tier === "signed-only") {
    t(() => assert.notEqual(got.tier, "fully-corroborated"));
    t(() => assert.equal(got.internal_consistency, "consistent"));
  }
  if (tier === "unverified") t(() => assert.notEqual(got.tier, "signed-only"));
}

t(() => assert.equal(tsaStatus({ ownPresent: false, ownVerified: false, lateVerified: false }), "missing"));
t(() => assert.equal(tsaStatus({ ownPresent: true, ownVerified: false, lateVerified: false }), "invalid"));
t(() => assert.equal(tsaStatus({ ownPresent: true, ownVerified: false, lateVerified: true }), "verified"));
t(() => assert.equal(tsaStatus({ ownPresent: true, ownVerified: true, lateVerified: false }), "verified"));
t(() => assert.equal(rekorStatus({ present: false }), "missing"));
t(() => assert.equal(rekorStatus({ present: true, mismatch: true }), "invalid"));
t(() => assert.equal(rekorStatus({ present: true, unreachable: true }), "unreachable"));
t(() => assert.equal(rekorStatus({ present: true }), "verified"));

t(() => {
  const signedOnly = row("consistent", "missing", "missing", 249);
  const full = row("consistent", "verified", "verified", 247);
  const mixed = rollupEvidence([full, signedOnly]);
  assert.equal(mixed.fully_corroborated, false);
  assert.notEqual(mixed.corroboration, "fully-corroborated");
  assert.equal(mixed.counts["signed-only"], 1);
  assert.deepEqual(mixed.not_fully_corroborated, [{ n: 249, tier: "signed-only", tsa: "missing", rekor: "missing" }]);
  const only = rollupEvidence([signedOnly, row("consistent", "invalid", "invalid", 250)]);
  assert.equal(only.corroboration, "signed-only");
  assert.equal(only.fully_corroborated, false);
  assert.equal(only.internal_consistency, "consistent");
  const allFull = rollupEvidence([full]);
  assert.equal(allFull.corroboration, "fully-corroborated");
  assert.equal(allFull.fully_corroborated, true);
  assert.equal(allFull.internal_consistency, "consistent");
});

t(() => {
  const ev = rollupEvidence([row("consistent", "missing", "missing")]);
  const separated = separateVerdicts(ev, { liveConsistent: true });
  assert.equal(separated.internal_consistency, "consistent");
  assert.equal(separated.corroboration, "signed-only");
  assert.equal(separated.fully_corroborated, false);
  const liveBad = separateVerdicts(rollupEvidence([row("consistent", "verified", "verified")]), { liveConsistent: false });
  assert.equal(liveBad.internal_consistency, "inconsistent");
  assert.equal(liveBad.corroboration, "fully-corroborated");
});

t(() => assert.equal(verifyTsaToken("bytes", "anchors/tsr/does-not-exist.tsr"), false));

const rows = readJsonl("anchors/log.jsonl");
const good = rows.find((item) => item.statement.n === 247);
const bad = rows.find((item) => item.statement.n === 248);
const goodText = canonicalize(good.statement);
const badText = canonicalize(bad.statement);
t(() => assert.equal(verifyTsaToken(goodText, good.tsa.token), true));
t(() => assert.equal(verifyTsaToken(goodText + " ", good.tsa.token), false));
t(() => assert.equal(verifyTsaToken(badText, bad.tsa.token), false));
t(() => {
  const partial = evidenceTier({
    n: 248,
    internal: "consistent",
    tsa: tsaStatus({ ownPresent: true, ownVerified: false, lateVerified: false }),
    rekor: "verified",
  });
  assert.equal(partial.tier, "partial");
  assert.equal(partial.fully_corroborated, false);
});

const auditor = fs.readFileSync("scripts/auditor.mjs", "utf8");
t(() => assert.match(auditor, /verdict: anchors\.length === 0 \? "AUDIT-EMPTY" : findings\.length \? "AUDIT-FAIL" : "AUDIT-PASS"/));
t(() => assert.match(auditor, /corroboration: evidence\.corroboration/));
t(() => assert.match(auditor, /internal_consistency: evidence\.internal_consistency/));
t(() => assert.match(auditor, /evidenceTier\(/));
t(() => assert.doesNotMatch(auditor, /verdict: evidence\.corroboration/));

console.log(`evidence-tier: ${n} passed`);
