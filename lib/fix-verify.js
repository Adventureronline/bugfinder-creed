// Phase 7A fix-verification lifecycle + single-finding retest logic.
//
// States: open -> fix-claimed -> verification-pending ->
// fixed | not-fixed | inconclusive. A retest that times out, hits a
// gone route (404/410 on the finding URL), is scope-denied, or never
// actually re-ran the check is INCONCLUSIVE — never "fixed". Fixed
// requires: the mapped check actually executed against the verified
// host and the finding (same fingerprint, or same checkId+path) no
// longer appears. Records key on (reportId, findingId); DB-backed
// when DATABASE_URL is configured, honest 503 shape otherwise.
import { getDb, persistenceConfigured } from "./store.js";

export const FIX_STATES = ["open", "fix-claimed", "verification-pending",
  "fixed", "not-fixed", "inconclusive"];

const TRANSITIONS = {
  open: ["fix-claimed", "verification-pending"],
  "fix-claimed": ["verification-pending", "open"],
  "verification-pending": ["fixed", "not-fixed", "inconclusive"],
  fixed: ["open", "verification-pending"],
  "not-fixed": ["fix-claimed", "verification-pending"],
  inconclusive: ["fix-claimed", "verification-pending"],
};
export function canTransition(from, to) {
  return (TRANSITIONS[from] || []).includes(to);
}

// checkId -> engine candidate type for single-check retest. Opt-in
// checks additionally need their config supplied again (never stored).
export const RETEST_CHECK_MAP = [
  [/^tier2\.xss\.reflected$/, "xss"],
  [/^tier2\.sqli\./, "sqli"],
  [/^tier2\.open-redirect$/, "redirect"],
  [/^tier2\.exposed-file$/, "exposed"],
  [/^tier2\.(dirlist|verbose-error)$/, "misc"],
  [/^tier2\.idor\./, "idor"],
  [/^tier2\.authz\./, "authzMatrix"],
  [/^tier2\.graphql\.introspection$/, "graphql"],
  [/^tier2\.graphql\./, "graphqlDeep"],
  [/^tier2\.cors\./, "corsDeep"],
  [/^tier2\.rate-limit/, "rateLimit"],
  [/^tier2\.stored-xss/, "storedXss"],
  [/^tier2\.dom-xss/, "domXss"],
  [/^auth\./, "authFlow"],
  [/^workflow\./, "workflow"],
  [/^tier2\.race\./, "race"],
  [/^tier2\.upload\./, "upload"],
  [/^tier2\.ssti/, "ssti"],
  [/^tier2\.xxe\./, "xxe"],
  [/^tier2\.(traversal|injection|host-header|cache\.deception|oauth|reset|mass-assignment|excessive-data|bfla|prototype-pollution|hpp|deserialization|sri|clickjacking|rate-limit\.sensitive)/, "audit7b"],
  [/^tier2\.cache\./, "cache"],
  [/^tier2\.ws\./, "websocket"],
  [/^tier2\.api-fuzz/, "apiFuzz"],
  [/^tier2\.blind-ssrf/, "blindSsrf"],
];
export function retestTypeFor(checkId) {
  for (const [re, type] of RETEST_CHECK_MAP)
    if (re.test(String(checkId || ""))) return type;
  return null;
}

const pathOf = (u) => { try { return new URL(u).pathname; } catch { return "-"; } };

// Decide fix state from a retest report. Pure; unit-tested.
// original: finding from the stored report. retestReport: new report
// (or null). probeStatus: HTTP status of a plain GET on finding URL
// when available (route-gone detection).
export function decideFixState({ original, retestReport, probeStatus = null, error = null } = {}) {
  if (error || !retestReport)
    return { state: "inconclusive",
      reason: `Retest did not complete (${error || "no report"}); a failed retest is never proof of a fix.` };
  if (probeStatus === 404 || probeStatus === 410)
    return { state: "inconclusive",
      reason: `Finding route returned HTTP ${probeStatus} (gone/moved); cannot distinguish fixed from removed — verify the route manually.` };
  if (retestReport.stoppedEarly)
    return { state: "inconclusive",
      reason: `Retest stopped early (${retestReport.stoppedEarly}); results partial.` };
  const type = retestTypeFor(original?.checkId);
  const trace = retestReport.planner?.trace || [];
  const ran = type === "misc"
    ? trace.some((t) => t.action === "misc")
    : trace.some((t) => t.action === type && t.outcome !== "skipped");
  if (!ran)
    return { state: "inconclusive",
      reason: `Mapped check "${type || "unknown"}" did not execute in the retest (config/auth missing or scope-denied); absence of the finding proves nothing.` };
  const still = (retestReport.findings || []).find((f) =>
    (original.fingerprint && f.fingerprint === original.fingerprint) ||
    (f.checkId === original.checkId && pathOf(f.url) === pathOf(original.url)));
  if (still)
    return { state: "not-fixed",
      reason: `Finding still present after retest (${still.checkId} at ${pathOf(still.url)}, ${still.confidence}).` };
  return { state: "fixed",
    reason: `Mapped check "${type}" re-ran against the verified host and the finding no longer appears. ` +
      `Fixed means this check no longer reproduces it — not that the class is eliminated everywhere.` };
}

export function createFixVerifyService({ store = null, nowFn = () => Date.now() } = {}) {
  const memory = new Map();
  const backend = store || {
    async get(reportId, findingId) {
      return memory.get(`${reportId}|${findingId}`) || null;
    },
    async put(record) { memory.set(`${record.reportId}|${record.findingId}`, record); },
  };
  async function getState(reportId, findingId) {
    return (await backend.get(reportId, findingId)) ||
      { reportId, findingId, state: "open", history: [] };
  }
  async function transition(reportId, findingId, to, { reason = null, checkId = null, host = null } = {}) {
    if (!FIX_STATES.includes(to)) return { ok: false, error: `Unknown state "${to}".` };
    const current = await getState(reportId, findingId);
    if (current.state !== to && !canTransition(current.state, to))
      return { ok: false, error: `Transition ${current.state} -> ${to} is not allowed.` };
    const record = {
      reportId, findingId,
      checkId: checkId || current.checkId || null,
      host: host || current.host || null,
      state: to,
      updatedAt: new Date(nowFn()).toISOString(),
      history: [...(current.history || []),
        { from: current.state, to, at: new Date(nowFn()).toISOString(),
          ...(reason ? { reason: String(reason).slice(0, 300) } : {}) }].slice(-20),
    };
    await backend.put(record);
    return { ok: true, record };
  }
  return {
    getState,
    claimFix: (reportId, findingId, meta) => transition(reportId, findingId, "fix-claimed", meta),
    beginVerification: (reportId, findingId, meta) =>
      transition(reportId, findingId, "verification-pending", meta),
    recordVerdict: (reportId, findingId, verdict, meta = {}) =>
      transition(reportId, findingId, verdict.state,
        { ...meta, reason: verdict.reason }),
    transition,
  };
}

// DB-backed store (Neon). Table created lazily; without DATABASE_URL
// callers get null and must refuse honestly.
let schemaReady = null;
export function dbFixVerifyStore() {
  if (!persistenceConfigured()) return null;
  const db = getDb();
  if (!db) return null;
  const ensure = async () => {
    if (!schemaReady) {
      schemaReady = db`CREATE TABLE IF NOT EXISTS fix_verifications (
        report_id text NOT NULL, finding_id text NOT NULL,
        check_id text, host text, state text NOT NULL,
        history jsonb NOT NULL DEFAULT '[]'::jsonb,
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (report_id, finding_id))`;
      schemaReady.catch(() => { schemaReady = null; });
    }
    return schemaReady;
  };
  return {
    async get(reportId, findingId) {
      await ensure();
      const rows = await db`SELECT report_id, finding_id, check_id, host, state, history, updated_at
        FROM fix_verifications WHERE report_id = ${reportId} AND finding_id = ${findingId} LIMIT 1`;
      const r = rows[0];
      return r ? { reportId: r.report_id, findingId: r.finding_id,
        checkId: r.check_id, host: r.host, state: r.state,
        history: r.history || [], updatedAt: r.updated_at } : null;
    },
    async put(record) {
      await ensure();
      await db`INSERT INTO fix_verifications (report_id, finding_id, check_id, host, state, history, updated_at)
        VALUES (${record.reportId}, ${record.findingId}, ${record.checkId}, ${record.host},
                ${record.state}, ${JSON.stringify(record.history)}::jsonb, now())
        ON CONFLICT (report_id, finding_id) DO UPDATE SET
          check_id = EXCLUDED.check_id, host = EXCLUDED.host,
          state = EXCLUDED.state, history = EXCLUDED.history, updated_at = now()`;
    },
  };
}
