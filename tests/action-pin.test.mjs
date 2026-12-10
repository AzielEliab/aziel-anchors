// SEC-012. Every uses: in every workflow step is a 40-hex commit SHA.
// Run: node tests/action-pin.test.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

globalThis.fetch = async (url) => {
  throw new Error("refused network " + url);
};

const SHA = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}$/;
const USES = /(?:^|[\s{,])["']?uses["']?\s*:\s*["']?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[^"'\s,}#]+)/gm;

export function workflowFiles(dir) {
  return fs.readdirSync(dir).filter((name) => name.endsWith(".yml") || name.endsWith(".yaml")).sort();
}

export function usesRefs(text) {
  return [...text.matchAll(USES)].map((match) => match[1]);
}

export function unpinnedUses(text) {
  return usesRefs(text).filter((ref) => !SHA.test(ref));
}

let n = 0;
const t = (fn) => { fn(); n++; };

const liveDir = ".github/workflows";
const live = workflowFiles(liveDir);
t(() => assert.ok(live.includes("witness.yml") && live.includes("test.yml") && live.includes("auditor.yml") && live.includes("rotate-keys.yml")));
for (const name of live) {
  const text = fs.readFileSync(path.join(liveDir, name), "utf8");
  const refs = usesRefs(text);
  t(() => assert.ok(refs.length > 0, name));
  t(() => assert.deepEqual(unpinnedUses(text), [], `${name} ${refs.join(",")}`));
}

const fixtureDir = "tests/fixtures/unpinned-uses";
const fixtureFiles = workflowFiles(fixtureDir);
t(() => assert.deepEqual(fixtureFiles, ["also.yaml", "extra.yml", "flow.yml"]));
const violations = [];
for (const name of fixtureFiles) {
  for (const ref of unpinnedUses(fs.readFileSync(path.join(fixtureDir, name), "utf8"))) violations.push(`${name} ${ref}`);
}
t(() => assert.ok(violations.some((row) => row === "extra.yml actions/checkout@v4")));
t(() => assert.ok(violations.some((row) => row === "also.yaml actions/setup-node@v4")));
t(() => assert.ok(violations.some((row) => row === "flow.yml actions/checkout@v4")));
t(() => assert.ok(violations.some((row) => row === "flow.yml actions/setup-node@v4")));
t(() => assert.equal(violations.some((row) => row.includes("11d5960a326750d5838078e36cf38b85af677262")), false));

t(() => {
  const text = fs.readFileSync(".github/workflows/auditor.yml", "utf8");
  const last = text.slice(text.lastIndexOf("\n      - name:"));
  assert.match(last, /Fail the job unless the sealed verdict is AUDIT-PASS/);
  assert.match(last, /node scripts\/audit-verdict-gate\.mjs/);
  assert.doesNotMatch(last, /git push/);
});

console.log(`action-pin: ${n} passed`);
