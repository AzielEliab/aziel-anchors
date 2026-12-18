// AUD-141 offline regression: synthetic Rekor entry signed by a generated P-256 key.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  parseRekorPublicKey,
  loadPinnedRekorKey,
  verifyRekorEntry,
  canonicalJson,
} from "../scripts/rekor-verify.mjs";

let passed = 0;
function test(name, fn) {
  fn();
  passed++;
  console.log("ok -", name);
}

const sha = (b) => crypto.createHash("sha256").update(b).digest();
const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const pinned = parseRekorPublicKey(publicKey.export({ type: "spki", format: "pem" }));
const other = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });

const TREE_ID = "4550998590437189948";
const OFFSET = 4347064786;
const TREE_SIZE = 11;

function leaf(bodyB64) {
  return sha(Buffer.concat([Buffer.from([0x00]), Buffer.from(bodyB64, "base64")]));
}
function node(l, r) {
  return sha(Buffer.concat([Buffer.from([0x01]), l, r]));
}

// Build an RFC 6962 tree of TREE_SIZE leaves.
const statementText = '{"n":1,"spec":"test"}';
const statementHash = sha(Buffer.from(statementText)).toString("hex");
const bodyB64 = Buffer.from(JSON.stringify({ apiVersion: "0.0.1", kind: "rekord", spec: { data: { hash: { algorithm: "sha256", value: statementHash } } } })).toString("base64");
const LEAF_INDEX = 5;
const leaves = [];
for (let i = 0; i < TREE_SIZE; i++) leaves.push(i === LEAF_INDEX ? leaf(bodyB64) : sha(Buffer.from("leaf-" + i)));

function mth(ls) {
  if (ls.length === 1) return ls[0];
  let k = 1;
  while (k * 2 < ls.length) k *= 2;
  return node(mth(ls.slice(0, k)), mth(ls.slice(k)));
}
function proof(ls, m) {
  if (ls.length === 1) return [];
  let k = 1;
  while (k * 2 < ls.length) k *= 2;
  if (m < k) return [...proof(ls.slice(0, k), m), mth(ls.slice(k))];
  return [...proof(ls.slice(k), m - k), mth(ls.slice(0, k))];
}
const root = mth(leaves);
const hashes = proof(leaves, LEAF_INDEX).map((h) => h.toString("hex"));

function checkpoint(rootBuf, size, key = privateKey, treeId = TREE_ID) {
  const text = "rekor.sigstore.dev - " + treeId + "\n" + size + "\n" + rootBuf.toString("base64") + "\n";
  const sig = crypto.sign("sha256", Buffer.from(text), key);
  const hint = Buffer.from(pinned.hint, "hex");
  return text + "\n\u2014 rekor.sigstore.dev " + Buffer.concat([hint, sig]).toString("base64") + "\n";
}

function makeEntry(key = privateKey) {
  const e = {
    body: bodyB64,
    integratedTime: 1797610327,
    logID: pinned.logId,
    logIndex: OFFSET + LEAF_INDEX,
    verification: {
      inclusionProof: {
        logIndex: LEAF_INDEX,
        treeSize: TREE_SIZE,
        rootHash: root.toString("hex"),
        hashes: [...hashes],
        checkpoint: checkpoint(root, TREE_SIZE),
      },
    },
  };
  const payload = canonicalJson({ body: e.body, integratedTime: e.integratedTime, logID: e.logID, logIndex: e.logIndex });
  e.verification.signedEntryTimestamp = crypto.sign("sha256", Buffer.from(payload), key).toString("base64");
  return e;
}
const expected = { statementHash, logIndex: OFFSET + LEAF_INDEX, uuid: "3f28651b144fe93c" + "ab".repeat(32) };
const clone = (o) => JSON.parse(JSON.stringify(o));
function resign(e, key = privateKey) {
  const payload = canonicalJson({ body: e.body, integratedTime: e.integratedTime, logID: e.logID, logIndex: e.logIndex });
  e.verification.signedEntryTimestamp = crypto.sign("sha256", Buffer.from(payload), key).toString("base64");
  return e;
}
function fails(e, exp = expected, code) {
  assert.throws(() => verifyRekorEntry(e, exp, pinned), (err) => !code || err.code === code, "expected failure " + (code || ""));
}

test("pinned keys/rekor.pub is the Rekor ECDSA P-256 key", () => {
  const p = loadPinnedRekorKey(new URL("../keys/rekor.pub", import.meta.url).pathname);
  assert.equal(p.logId, "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d");
});

test("valid entry verifies", () => {
  const r = verifyRekorEntry(makeEntry(), expected, pinned);
  assert.equal(r.ok, true);
  assert.equal(r.rootHash, root.toString("hex"));
});

test("tampered body hash fails", () => {
  fails(makeEntry(), { ...expected, statementHash: "00".repeat(32) }, "REKOR-BODY-MISMATCH");
  const e = makeEntry();
  e.body = Buffer.from(JSON.stringify({ spec: { data: { hash: { value: "11".repeat(32) } } } })).toString("base64");
  fails(e);
});

test("tampered or missing SET fails", () => {
  const e = makeEntry();
  const sig = Buffer.from(e.verification.signedEntryTimestamp, "base64");
  sig[sig.length - 1] ^= 0x01;
  e.verification.signedEntryTimestamp = sig.toString("base64");
  fails(e, expected, "REKOR-SET-BAD");
  const m = makeEntry();
  delete m.verification.signedEntryTimestamp;
  fails(m, expected, "REKOR-SET-MISSING");
  fails(makeEntry(other.privateKey), expected, "REKOR-SET-BAD");
  const t = makeEntry();
  t.integratedTime += 1;
  fails(t, expected, "REKOR-SET-BAD");
});

test("wrong logID fails", () => {
  const e = makeEntry();
  e.logID = "ff".repeat(32);
  resign(e);
  fails(e, expected, "REKOR-LOGID-MISMATCH");
});

test("tampered Merkle hashes or rootHash fail", () => {
  const e = makeEntry();
  const h = e.verification.inclusionProof.hashes[0];
  e.verification.inclusionProof.hashes[0] = (h[0] === "0" ? "1" : "0") + h.slice(1);
  fails(e, expected, "REKOR-PROOF-BAD");
  const r = makeEntry();
  r.verification.inclusionProof.rootHash = "22".repeat(32);
  fails(r, expected, "REKOR-PROOF-BAD");
  const s = makeEntry();
  s.verification.inclusionProof.hashes = s.verification.inclusionProof.hashes.slice(1);
  fails(s);
  const x = makeEntry();
  delete x.verification.inclusionProof;
  fails(x, expected, "REKOR-PROOF-MISSING");
});

test("tampered checkpoint signature or root fails", () => {
  const e = makeEntry();
  e.verification.inclusionProof.checkpoint = checkpoint(root, TREE_SIZE, other.privateKey);
  fails(e, expected, "REKOR-CHECKPOINT-BAD");
  const m = makeEntry();
  delete m.verification.inclusionProof.checkpoint;
  fails(m, expected, "REKOR-CHECKPOINT-MISSING");
  // validly signed checkpoint for a different root
  const d = makeEntry();
  d.verification.inclusionProof.checkpoint = checkpoint(sha(Buffer.from("other")), TREE_SIZE);
  fails(d, expected, "REKOR-CHECKPOINT-MISMATCH");
  const z = makeEntry();
  z.verification.inclusionProof.checkpoint = checkpoint(root, TREE_SIZE + 1);
  fails(z, expected, "REKOR-CHECKPOINT-MISMATCH");
});

test("mismatched logIndex fails", () => {
  fails(makeEntry(), { ...expected, logIndex: expected.logIndex + 1 }, "REKOR-LOGINDEX-MISMATCH");
  const e = makeEntry();
  e.verification.inclusionProof.logIndex = LEAF_INDEX + 1;
  fails(e);
  const u = makeEntry();
  fails(u, { ...expected, uuid: "108e9186e8c5677a" + "ab".repeat(32) }, "REKOR-LOGINDEX-MISMATCH");
});

test("unknown shard fails closed", () => {
  const e = makeEntry();
  e.verification.inclusionProof.checkpoint = checkpoint(root, TREE_SIZE, privateKey, "12345");
  fails(e, expected, "REKOR-SHARD-UNKNOWN");
});

console.log("AUD-141 rekor verify tests passed:", passed);
