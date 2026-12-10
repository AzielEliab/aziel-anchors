// Fail the auditor job when the audit receipt it just sealed is not AUDIT-PASS. The receipt is
// already committed (append-only); this only turns a silent red verdict into a red job, so GitHub
// notifies the owner. Exit 1 on AUDIT-FAIL / AUDIT-EMPTY / unreadable log.
import fs from "node:fs";
import { fileURLToPath } from "node:url";

export function gateVerdict(lastLine) {
  let r;
  try { r = JSON.parse(lastLine); } catch { return { ok: false, message: "audits/log.jsonl: last line is not JSON" }; }
  const s = r && r.statement;
  if (!s || !s.verdict) return { ok: false, message: "audits/log.jsonl: last line has no verdict" };
  if (s.verdict === "AUDIT-PASS") return { ok: true, message: `audit n=${s.n} AUDIT-PASS` };
  const codes = [...new Set((s.findings || []).map((f) => `${f.code}${f.n ? "@" + f.n : ""}`))];
  if (s.witness_freshness && s.witness_freshness.alert) codes.push(s.witness_freshness.alert);
  const listed = codes.join(", ");
  return { ok: false, message: `audit n=${s.n} ${s.verdict}: ${listed || "no findings listed"}` };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const lines = fs.readFileSync(process.argv[2] || "audits/log.jsonl", "utf8").trim().split("\n");
  const g = gateVerdict(lines[lines.length - 1] || "");
  console.log(g.ok ? g.message : `::error title=AUDIT VERDICT NOT PASS::${g.message}`);
  process.exit(g.ok ? 0 : 1);
}
