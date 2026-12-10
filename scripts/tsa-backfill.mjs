// Re-timestamp witness statements whose RFC 3161 token is missing or was a rejected TSA reply.
// Walks the ordered TSA list (freetsa.org, then https://timestamp.sectigo.com). Never edits
// anchors/log.jsonl and never overwrites an existing token. A new token over the same statement
// bytes goes to anchors/tsr/late/<n>.tsr and is recorded in anchors/tsr/late/index.json, with its
// real gen_time and the authority that issued it. A late token proves the statement existed by
// gen_time, not at witness time. Best-effort: exits 0 when every TSA is down; the auditor keeps
// reporting the gap until a token verifies.
import fs from "node:fs";
import path from "node:path";
import { canonicalize, readJsonl } from "./lib.mjs";
import { LATE_DIR, assessRowTsa, readLateIndex, requestToken } from "./tsa.mjs";

const rows = readJsonl("anchors/log.jsonl");
const index = readLateIndex();
let changed = false;
let failed = 0;
for (const row of rows) {
  const n = row.statement.n;
  const text = canonicalize(row.statement);
  const late = index[n] ? path.join(LATE_DIR, `${n}.tsr`) : null;
  // graceMs 0 backfills a missing token immediately. genTime grace stays the default 24 h,
  // so a witness-time token is not treated as late just because this step does not wait.
  const state = assessRowTsa(row, text, { lateFile: late, lateMeta: index[n] || null, graceMs: 0 }).state;
  if (state === "ok" || state === "late") continue;
  const out = path.join(LATE_DIR, `${n}.tsr`);
  try {
    const got = await requestToken(text, out, { attempts: 2, delayMs: 2000 });
    index[n] = { token: out, gen_time: got.gen_time, requested_at: new Date().toISOString(), authority: got.authority, tsa_id: got.id, replaces: row.tsa && row.tsa.token ? row.tsa.token : null, reason: state === "bad" ? "original token was not a granted TSA reply" : "no token was recorded at witness time" };
    changed = true;
    console.log(`late token for statement ${n}: gen_time ${got.gen_time}`);
  } catch (err) {
    failed++;
    console.log(`statement ${n} still without a valid token: ${err.message}`);
    if (failed >= 2) { console.log("TSA still unhealthy; stopping this run"); break; }
  }
}
if (changed) fs.writeFileSync(path.join(LATE_DIR, "index.json"), JSON.stringify(index, null, 2) + "\n");
