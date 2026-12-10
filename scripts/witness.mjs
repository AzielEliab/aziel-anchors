// AZRT-ANCHOR-1.0 witness. Runs in GitHub Actions of AzielEliab/aziel-anchors only.
// Pulls aziel-runtime heads, signs a chained statement with WITNESS_ED25519_PKCS8 (Actions secret),
// gets an RFC 3161 token from freetsa.org and a Sigstore Rekor entry, appends anchors/log.jsonl.
import fs from "node:fs";
import { execFileSync } from "node:child_process";
import { readExternalHeads } from "./external-heads.mjs";
import { buildOf, buildChanged, buildSource, isFlap } from "./build-identity.mjs";
import { assessBuildProvenance, loadCiAttestation, provenanceWarrantsAnchor, withProvenance } from "./build-provenance.mjs";
import { receiptKeyAlert, lastRecordedKey } from "./receipt-key-guard.mjs";
import { continuityDecision, DEGRADED_LOG } from "./anchor-continuity.mjs";
import { appendScheduleRecord, assessWitnessSchedule, readLastScheduleRecord, SCHEDULE_LOG, witnessScheduleRecord } from "./witness-freshness.mjs";
import { RUNTIME, ZERO, canonicalize, sha256, loadKey, sign, readJsonl, getJson, rekorSubmit } from "./lib.mjs";

const LOG = "anchors/log.jsonl";
const pinned = fs.readFileSync("keys/witness.pub", "utf8").trim();
const { key, pub, pem } = loadKey("WITNESS_ED25519_PKCS8");
if (pub !== pinned) throw new Error("witness secret does not match keys/witness.pub");

const log = readJsonl(LOG);
const last = log[log.length - 1];
const heads = await getJson(`${RUNTIME}/v1/anchor/heads`);
// Independent second read of the checkpointed stores, straight from their own public ledgers.
const independent = {};
for (const name of ["aznews", "4dmap"]) {
  try {
    const led = await getJson(`${RUNTIME}/v1/${name}/ledger`);
    if (led.checkpoint_tip) independent[name] = { n: led.checkpoint_tip.n, cp_hash: led.checkpoint_tip.cp_hash, to_seq: led.checkpoint_tip.to_seq };
  } catch (err) {
    independent[name] = { error: String(err.message).slice(0, 120) };
  }
}
// AZRT-KEYS-1.0: fail closed (no statement, failed run = alert) when the receipt key changed without the old
// key being retired, or was dropped. Compared against the newest key recorded in the log, not only the last row.
const keyAlert = receiptKeyAlert(lastRecordedKey(log), heads.receipt_key ?? null);
if (keyAlert) {
  const decision = continuityDecision(keyAlert, {
    now: new Date().toISOString(),
    previousRunAt: (readLastScheduleRecord(SCHEDULE_LOG) || {}).run_at || null,
    statementObservedAt: last ? last.statement.observed_at : null,
  });
  fs.appendFileSync(DEGRADED_LOG, JSON.stringify(decision.degraded) + "\n");
  console.error(`::error::${keyAlert.code}: receipt key ${keyAlert.from} -> ${keyAlert.to}; anchoring halted; outage recorded in ${DEGRADED_LOG}`);
  throw new Error(keyAlert.code);
}
// EXTERNAL-HEADS-1.0: godlock.uk ledger head and corpus receipt tip, read from their own endpoints.
const external = await readExternalHeads();
const sameHeads = last && canonicalize(last.statement.heads.chains) === canonicalize(heads.chains) && canonicalize(last.statement.heads.stores) === canonicalize(heads.stores) &&
  canonicalize(headsOnly(last.statement.external)) === canonicalize(headsOnly(external)) &&
  // AZRT-KEYS-1.0: a receipt key change (new epoch) is anchored even when no head moved.
  canonicalize(last.statement.receipt_key ?? null) === canonicalize(heads.receipt_key ?? null);
// RIB-041: a redeploy (new git_sha / version_id) is anchored even when no head moved.
// The self-report is marked self_consistent. CI provenance (and Cloudflare, only when
// CLOUDFLARE_READONLY_TOKEN is set) is recorded beside it and is not labeled verified.
const reported = buildOf(heads);
const attestation = await loadCiAttestation(process.env);
const assessed = await assessBuildProvenance(heads, { attestation, env: process.env });
const build = withProvenance(reported, assessed);
const src = buildSource(heads);
if (!src.version_id_published) console.log(`warning: version_id null in this statement: ${src.reason}`);
console.log(`build assurance git_sha=${build.assurance.git_sha} version_id=${build.assurance.version_id} ci=${build.provenance.ci.status} cloudflare=${build.provenance.cloudflare.status}`);
let sameBuild = !buildChanged(last && last.statement, build);
// Anti-flap (real flaps only): A, B, then A again within 15 min of the newest statement is skipped.
if (sameHeads && !sameBuild && isFlap(log, build)) {
  console.log(`build ${build.version_id} flapped back within 15 min of statement ${last.statement.n} - build-only statement skipped`);
  sameBuild = true;
}
const provenanceNews = provenanceWarrantsAnchor(last && last.statement, build);
if (sameHeads && sameBuild && !provenanceNews && process.env.FORCE !== "1") {
  noteSchedule(last.statement.observed_at, last.statement.n);
  console.log("heads and build unchanged since statement", last.statement.n, "- nothing to anchor");
  process.exit(0);
}
const statement = {
  spec: "AZRT-ANCHOR-1.0",
  n: log.length + 1,
  prev_statement_hash: last ? last.statement_hash : ZERO,
  observed_at: new Date().toISOString(),
  source: `${RUNTIME}/v1/anchor/heads`,
  // Additive (AZRT-ANCHOR-1.0 key-epoch update): the runtime's live GIT_SHA at the top level.
  // Statements before this field verify unchanged (canonical JSON of what was signed).
  git_sha: heads.git_sha || null,
  // Additive (RIB-041 AZRT-BUILD-WITNESS-1.0): self-reported version_id + git_sha, signed with
  // the heads. assurance is self_consistent / inconsistent / absent, never verified.
  // provenance is the CI (and optional Cloudflare) comparison. Older statements omit both
  // and verify unchanged. This file is append-only; earlier log lines are not rewritten.
  build,
  heads: { chains: heads.chains, stores: heads.stores, version: heads.version, git_sha: heads.git_sha, at: heads.at },
  // Additive (AZRT-KEYS-1.0): the runtime's held receipt key (public parts) or null, so each receipt key
  // epoch is recorded in this signed log. Statements before this field verify unchanged.
  receipt_key: heads.receipt_key ?? null,
  independent,
  external,
  witness: { repo: "AzielEliab/aziel-anchors", run_id: process.env.GITHUB_RUN_ID || null, key: "keys/witness.pub" },
};
const text = canonicalize(statement);
const statement_hash = sha256(text);
const sig = sign(key, text);

let tsa = null;
try {
  fs.writeFileSync("/tmp/statement.txt", text);
  execFileSync("openssl", ["ts", "-query", "-data", "/tmp/statement.txt", "-sha256", "-cert", "-out", "/tmp/q.tsq"]);
  const res = await fetch("https://freetsa.org/tsr", { method: "POST", headers: { "content-type": "application/timestamp-query" }, body: fs.readFileSync("/tmp/q.tsq") });
  if (!res.ok) throw new Error("freetsa " + res.status);
  const path = `anchors/tsr/${statement.n}.tsr`;
  fs.writeFileSync(path, Buffer.from(await res.arrayBuffer()));
  const txt = execFileSync("openssl", ["ts", "-reply", "-in", path, "-text"]).toString();
  const m = txt.match(/Time stamp: (.+)/);
  tsa = { authority: "https://freetsa.org", rfc: 3161, token: path, gen_time: m ? m[1].trim() : null };
} catch (err) {
  console.log("TSA skipped:", err.message);
}
let rekor = null;
try {
  rekor = await rekorSubmit(pem, text, sig);
} catch (err) {
  console.log("Rekor skipped:", err.message);
}
const row = { statement, statement_hash, public_key: pub, sig, tsa, rekor };
fs.appendFileSync(LOG, JSON.stringify(row) + "\n");
noteSchedule(statement.observed_at, statement.n);
console.log(`anchored n=${statement.n} ${statement_hash} chains=${heads.chains.length} tsa=${Boolean(tsa)} rekor=${rekor ? rekor.log_index : null}`);

function noteSchedule(statementObservedAt, statementN) {
  const now = new Date().toISOString();
  const previous = readLastScheduleRecord(SCHEDULE_LOG);
  const previousRunAt = previous && previous.run_at ? previous.run_at : null;
  const judged = assessWitnessSchedule({ previousRunAt, statementObservedAt, now });
  appendScheduleRecord(SCHEDULE_LOG, witnessScheduleRecord({
    previousRunAt,
    statementObservedAt,
    statementN,
    now,
  }));
  if (judged.alert) {
    console.log(`::warning title=${judged.alert}::${judged.alert}: schedule gap ${judged.schedule_gap_ms} ms exceeds ${judged.interval_ms} ms; witness_age_ms=${judged.witness_age_ms}; not a current witness`);
  } else {
    console.log(`witness schedule gap ${judged.schedule_gap_ms} ms is within ${judged.interval_ms} ms; witness_age_ms=${judged.witness_age_ms}; statement_state=${judged.statement_state}`);
  }
}

function headsOnly(ext) {
  const o = {};
  for (const [k, v] of Object.entries(ext || {})) o[k] = v && v.anchored ? v.head : null;
  return o;
}
