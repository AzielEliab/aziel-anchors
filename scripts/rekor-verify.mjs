// AUD-141: cryptographic verification of Sigstore Rekor entries.
// Verifies the Signed Entry Timestamp (SET), logID, logIndex, the RFC 6962 Merkle
// inclusion proof, and the signed checkpoint note, all against the pinned Rekor
// public key in keys/rekor.pub. Uses only node:crypto. Fails closed: every
// function throws RekorVerifyError on any missing or invalid field.
import crypto from "node:crypto";
import fs from "node:fs";

export class RekorVerifyError extends Error {
  constructor(code, message) {
    super(message ? code + ": " + message : code);
    this.code = code;
  }
}

function fail(code, message) {
  throw new RekorVerifyError(code, message);
}

const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest();

/** RFC 8785-style canonical JSON (sorted keys, no whitespace) for the SET payload. */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) fail("REKOR-SET-BAD", "non-finite number");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

export function loadPinnedRekorKey(path = "keys/rekor.pub") {
  const pem = fs.readFileSync(path, "utf8");
  return parseRekorPublicKey(pem);
}

export function parseRekorPublicKey(pem) {
  const key = crypto.createPublicKey(pem);
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    fail("REKOR-KEY-BAD", "pinned Rekor key must be ECDSA P-256");
  }
  const der = key.export({ type: "spki", format: "der" });
  const logId = sha256(der).toString("hex");
  return { key, logId, hint: logId.slice(0, 8) };
}

function isIndex(v) {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function ecdsaVerify(key, message, sigDer) {
  try {
    return crypto.verify("sha256", message, key, sigDer);
  } catch {
    return false;
  }
}

/** Verify the Signed Entry Timestamp over canonical {body, integratedTime, logID, logIndex}. */
export function verifySignedEntryTimestamp(entry, pinned) {
  const set = entry?.verification?.signedEntryTimestamp;
  if (typeof set !== "string" || set === "") fail("REKOR-SET-MISSING");
  for (const f of ["body", "logID"]) if (typeof entry[f] !== "string" || entry[f] === "") fail("REKOR-SET-BAD", "missing " + f);
  if (!isIndex(entry.integratedTime) || !isIndex(entry.logIndex)) fail("REKOR-SET-BAD", "missing integratedTime/logIndex");
  if (entry.logID.toLowerCase() !== pinned.logId) fail("REKOR-LOGID-MISMATCH");
  const payload = canonicalJson({
    body: entry.body,
    integratedTime: entry.integratedTime,
    logID: entry.logID,
    logIndex: entry.logIndex,
  });
  if (!ecdsaVerify(pinned.key, Buffer.from(payload, "utf8"), Buffer.from(set, "base64"))) fail("REKOR-SET-BAD", "signature");
  return true;
}

/** RFC 6962 inclusion proof verification. Returns the computed root (hex). */
export function computeRootFromInclusionProof(leafHash, leafIndex, treeSize, hashes) {
  if (!isIndex(leafIndex) || !isIndex(treeSize) || treeSize === 0 || leafIndex >= treeSize) fail("REKOR-PROOF-BAD", "index/size");
  if (!Array.isArray(hashes)) fail("REKOR-PROOF-MISSING", "hashes");
  let fn = leafIndex;
  let sn = treeSize - 1;
  let r = leafHash;
  for (const p of hashes) {
    if (typeof p !== "string" || !/^[0-9a-fA-F]{64}$/.test(p)) fail("REKOR-PROOF-BAD", "hash encoding");
    if (sn === 0) fail("REKOR-PROOF-BAD", "proof too long");
    const pb = Buffer.from(p, "hex");
    if (fn % 2 === 1 || fn === sn) {
      r = sha256(Buffer.concat([Buffer.from([0x01]), pb, r]));
      while (fn % 2 === 0 && fn !== 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      r = sha256(Buffer.concat([Buffer.from([0x01]), r, pb]));
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  if (sn !== 0) fail("REKOR-PROOF-BAD", "proof too short");
  return r.toString("hex");
}

export function rekorLeafHash(bodyB64) {
  if (typeof bodyB64 !== "string" || bodyB64 === "" || !/^[A-Za-z0-9+/]+={0,2}$/.test(bodyB64)) fail("REKOR-BODY-BAD");
  return sha256(Buffer.concat([Buffer.from([0x00]), Buffer.from(bodyB64, "base64")]));
}

/**
 * Known Rekor shards: global logIndex = shard offset + shard-local inclusionProof.logIndex.
 * Offsets are the cumulative tree sizes of earlier shards (from GET /api/v1/log).
 * An unknown shard fails closed.
 */
export const REKOR_SHARD_OFFSETS = Object.freeze({
  "1193050959916656506": 121904262, // tree 108e9186e8c5677a (inactive)
  "4550998590437189948": 4347064786, // tree 3f28651b144fe93c (active as of 2026-12)
});

/** Parse and verify a signed checkpoint note. Returns { treeId, treeSize, rootHash }. */
export function verifyCheckpoint(note, pinned) {
  if (typeof note !== "string" || note === "") fail("REKOR-CHECKPOINT-MISSING");
  const split = note.indexOf("\n\n");
  if (split < 0) fail("REKOR-CHECKPOINT-BAD", "no signature block");
  const text = note.slice(0, split + 1);
  const sigLines = note.slice(split + 2).split("\n").filter((l) => l !== "");
  const lines = text.slice(0, -1).split("\n");
  if (lines.length < 3) fail("REKOR-CHECKPOINT-BAD", "short note");
  const m = /^(.+) - ([0-9]+)$/.exec(lines[0]);
  if (!m) fail("REKOR-CHECKPOINT-BAD", "origin line");
  if (!/^[0-9]+$/.test(lines[1])) fail("REKOR-CHECKPOINT-BAD", "tree size");
  const treeSize = Number(lines[1]);
  if (!isIndex(treeSize)) fail("REKOR-CHECKPOINT-BAD", "tree size");
  const root = Buffer.from(lines[2], "base64");
  if (root.length !== 32 || root.toString("base64") !== lines[2]) fail("REKOR-CHECKPOINT-BAD", "root hash");
  let verified = false;
  for (const line of sigLines) {
    if (!line.startsWith("\u2014 ")) continue;
    const parts = line.slice(2).split(" ");
    if (parts.length !== 2) continue;
    const raw = Buffer.from(parts[1], "base64");
    if (raw.length <= 4) continue;
    if (raw.subarray(0, 4).toString("hex") !== pinned.hint) continue;
    if (ecdsaVerify(pinned.key, Buffer.from(text, "utf8"), raw.subarray(4))) {
      verified = true;
      break;
    }
  }
  if (!verified) fail("REKOR-CHECKPOINT-BAD", "signature");
  return { origin: m[1], treeId: m[2], treeSize, rootHash: root.toString("hex") };
}

/**
 * Verify one Rekor entry end to end.
 * entry: the per-UUID object from GET /api/v1/log/entries/{uuid}.
 * expected: { statementHash: hex sha256 of the anchored text, logIndex?: anchored global log index, uuid?: anchored uuid }
 */
export function verifyRekorEntry(entry, expected, pinned, shardOffsets = REKOR_SHARD_OFFSETS) {
  if (!entry || typeof entry !== "object") fail("REKOR-ENTRY-MISSING");
  if (typeof entry.body !== "string") fail("REKOR-BODY-BAD");
  let body;
  try {
    body = JSON.parse(Buffer.from(entry.body, "base64").toString("utf8"));
  } catch {
    fail("REKOR-BODY-BAD", "not JSON");
  }
  const value = body?.spec?.data?.hash?.value;
  if (typeof expected?.statementHash !== "string" || value !== expected.statementHash) fail("REKOR-BODY-MISMATCH");

  verifySignedEntryTimestamp(entry, pinned);

  if (!isIndex(entry.logIndex)) fail("REKOR-LOGINDEX-MISMATCH", "missing entry logIndex");
  if (expected.logIndex !== undefined && expected.logIndex !== null) {
    if (!isIndex(Number(expected.logIndex)) || Number(expected.logIndex) !== entry.logIndex) fail("REKOR-LOGINDEX-MISMATCH", "anchored log_index");
  }

  const ip = entry.verification?.inclusionProof;
  if (!ip || typeof ip !== "object") fail("REKOR-PROOF-MISSING");
  if (!isIndex(ip.logIndex) || !isIndex(ip.treeSize)) fail("REKOR-PROOF-BAD", "missing logIndex/treeSize");
  if (typeof ip.rootHash !== "string" || !/^[0-9a-fA-F]{64}$/.test(ip.rootHash)) fail("REKOR-PROOF-BAD", "rootHash");

  const root = computeRootFromInclusionProof(rekorLeafHash(entry.body), ip.logIndex, ip.treeSize, ip.hashes);
  if (root !== ip.rootHash.toLowerCase()) fail("REKOR-PROOF-BAD", "computed root differs");

  const cp = verifyCheckpoint(ip.checkpoint, pinned);
  if (cp.rootHash !== ip.rootHash.toLowerCase()) fail("REKOR-CHECKPOINT-MISMATCH", "root");
  if (cp.treeSize !== ip.treeSize) fail("REKOR-CHECKPOINT-MISMATCH", "tree size");

  const offset = Object.prototype.hasOwnProperty.call(shardOffsets, cp.treeId) ? shardOffsets[cp.treeId] : undefined;
  if (offset === undefined) fail("REKOR-SHARD-UNKNOWN", cp.treeId);
  if (ip.logIndex + offset !== entry.logIndex) fail("REKOR-LOGINDEX-MISMATCH", "proof logIndex + shard offset");
  if (typeof expected.uuid === "string" && expected.uuid.length >= 16) {
    const treeHex = BigInt(cp.treeId).toString(16).padStart(16, "0");
    if (expected.uuid.slice(0, 16).toLowerCase() !== treeHex) fail("REKOR-LOGINDEX-MISMATCH", "uuid tree id");
  }
  return { ok: true, logIndex: entry.logIndex, treeSize: ip.treeSize, rootHash: root };
}
