// SEC-012. Privileged workflows reference Actions by commit SHA, not a moving tag.
// Run: node tests/action-pin.test.mjs
import assert from "node:assert/strict";
import fs from "node:fs";

const FILES = [
  ".github/workflows/witness.yml",
  ".github/workflows/auditor.yml",
  ".github/workflows/rotate-keys.yml",
  ".github/workflows/test.yml",
];
const USES = /^\s*-\s*uses:\s*(\S+)/gm;
const SHA = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}$/;

let n = 0;
for (const file of FILES) {
  const text = fs.readFileSync(file, "utf8");
  const uses = [...text.matchAll(USES)].map((match) => match[1]);
  assert.ok(uses.length > 0, `${file} has no uses: steps`);
  for (const ref of uses) {
    assert.match(ref, SHA, `${file} uses ${ref}`);
    assert.doesNotMatch(ref, /@(v\d+|main|master|latest)$/);
    n++;
  }
}
console.log(`action-pin: ${n} passed`);
