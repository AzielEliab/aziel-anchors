// SEC-010. The published operator root stays null. Unauthorized rotation is refused.
// No key is generated. The custody procedure is marked needs owner decision.
// Run: node tests/operator-root-custody.test.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import { operatorRootCustodyStatus, OWNER_DECISION } from "../scripts/operator-root-custody.mjs";
import { loadPinnedRoot, verifyWitnessRotation } from "../scripts/witness-rotation.mjs";

let n = 0;
const t = (fn) => { fn(); n++; };

const pin = JSON.parse(fs.readFileSync("keys/operator-root.json", "utf8"));
t(() => assert.equal(pin.public_key, null));
t(() => assert.equal(loadPinnedRoot(), null));

const status = operatorRootCustodyStatus();
t(() => assert.equal(status.decision, "needs owner decision"));
t(() => assert.equal(status.decision, OWNER_DECISION));
t(() => assert.equal(status.public_key, null));
t(() => assert.equal(status.rotation_code, "WITNESS-ROTATION-NO-ROOT"));
t(() => assert.equal(status.generates_keys, false));
t(() => assert.equal(operatorRootCustodyStatus(null).rotation_code, "WITNESS-ROTATION-NO-ROOT"));
t(() => assert.equal(operatorRootCustodyStatus("").decision, OWNER_DECISION));

t(() => assert.equal(
  verifyWitnessRotation(
    { spec: "AZRT-WITNESS-ROTATION-1.0", role: "witness", sig_old: "aa", sig_root: "bb" },
    { oldWitnessPub: "x", rootPub: null },
  ).code,
  "WITNESS-ROTATION-NO-ROOT",
));

const doc = fs.readFileSync("docs/operator-root-custody.md", "utf8");
t(() => assert.match(doc, /needs owner decision/));
t(() => assert.match(doc, /WITNESS-ROTATION-NO-ROOT/));
t(() => assert.match(doc, /does not generate/i));
t(() => assert.match(doc, /No such key exists yet/));
t(() => assert.doesNotMatch(doc, /The owner holds the root private key/));
t(() => assert.match(doc, /Paid satellite stays HELD/));
t(() => assert.match(doc, /Cap-7 is not ICANN/));
t(() => assert.doesNotMatch(doc, /BEGIN PRIVATE KEY/));
t(() => assert.doesNotMatch(doc, /"public_key"\s*:\s*"[A-Za-z0-9_-]{43}"/));

const custodySrc = fs.readFileSync("scripts/operator-root-custody.mjs", "utf8");
t(() => assert.doesNotMatch(custodySrc, /generateKeyPair|Ed25519PrivateKey|randomBytes/));

const rotate = fs.readFileSync(".github/workflows/rotate-keys.yml", "utf8");
const gateAt = rotate.indexOf("scripts/witness-rotation.mjs");
const mintAt = rotate.indexOf("Ed25519PrivateKey.generate");
t(() => assert.ok(gateAt !== -1 && mintAt !== -1 && gateAt < mintAt));

console.log(`operator-root-custody: ${n} passed`);
