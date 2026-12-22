// Phase 7C adjudication feedback loop: a human confirms / rejects /
// downgrades a finding; labels are stored (finding_labels) and export
// as a labelled dataset for triage retraining (lib/retrain.js).
// Auth: workspace member+ token with the report shared in that
// workspace, OR the report token (the unguessable persisted report id
// itself — same trust as the shareable link). Labels never mutate the
// finding; downgrade records the human's severity opinion separately.
import { randomBytes } from "node:crypto";
import { getDb, getScan, getTier2Scan, isValidScanId } from "./store.js";
import { workspaceService, roleAtLeast } from "./workspaces.js";
import { extractFeatures } from "./ml/features.js";
import { redactSecrets } from "./redact.js";

export const LABELS = ["confirmed", "rejected", "downgraded"];
export const MIN_RETRAIN_LABELS = 20;
const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export function validateLabel(input = {}) {
  if (!["scan", "tier2"].includes(input.kind)) return { ok: false, error: "kind must be scan or tier2." };
  if (!isValidScanId(input.reportId)) return { ok: false, error: "reportId must be a persisted report id." };
  if (typeof input.findingId !== "string" || !input.findingId || input.findingId.length > 80)
    return { ok: false, error: "findingId is required." };
  if (!LABELS.includes(input.label)) return { ok: false, error: `label must be one of ${LABELS.join(", ")}.` };
  if (input.label === "downgraded" && !SEVERITIES.includes(input.downgradeTo))
    return { ok: false, error: "downgraded requires downgradeTo severity." };
  const note = input.note === undefined ? null : String(input.note).slice(0, 300);
  return { ok: true, value: { kind: input.kind, reportId: input.reportId,
    findingId: input.findingId, label: input.label,
    downgradeTo: input.label === "downgraded" ? input.downgradeTo : null, note } };
}

// Redacted finding snapshot stored with the label: enough to retrain
// (features) and audit, never raw evidence values beyond redaction.
export function findingSnapshot(f) {
  return { checkId: f.checkId, title: redactSecrets(String(f.title || "")).slice(0, 200),
    severity: f.severity, confidence: f.confidence, cwe: f.cwe || null,
    bountyEligibility: f.bountyEligibility || null,
    evidence: redactSecrets(String(f.evidence || "")).slice(0, 400),
    urlPath: (() => { try { return new URL(f.url).pathname; } catch { return "/"; } })(),
    features: extractFeatures(f) };
}

let schemaReady = null;
async function ensureSchema(db) {
  if (!schemaReady) {
    schemaReady = (async () => {
      await db`CREATE TABLE IF NOT EXISTS finding_labels (
        id text PRIMARY KEY, kind text NOT NULL, report_id text NOT NULL,
        finding_id text NOT NULL, label text NOT NULL, downgrade_to text,
        note text, actor text NOT NULL, snapshot jsonb NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (kind, report_id, finding_id, actor))`;
    })();
    schemaReady.catch(() => { schemaReady = null; });
  }
  return schemaReady;
}
function neonStore() {
  const db = getDb();
  if (!db) return null;
  return {
    async upsert(row) {
      await ensureSchema(db);
      await db`INSERT INTO finding_labels (id, kind, report_id, finding_id, label,
          downgrade_to, note, actor, snapshot)
        VALUES (${row.id}, ${row.kind}, ${row.report_id}, ${row.finding_id}, ${row.label},
          ${row.downgrade_to}, ${row.note}, ${row.actor}, ${JSON.stringify(row.snapshot)}::jsonb)
        ON CONFLICT (kind, report_id, finding_id, actor) DO UPDATE
          SET label = EXCLUDED.label, downgrade_to = EXCLUDED.downgrade_to,
              note = EXCLUDED.note, snapshot = EXCLUDED.snapshot, created_at = now()`;
      return row;
    },
    async list(limit = 1000) {
      await ensureSchema(db);
      return db`SELECT * FROM finding_labels ORDER BY created_at DESC LIMIT ${limit}`;
    },
    async count() {
      await ensureSchema(db);
      const rows = await db`SELECT count(*)::int AS n FROM finding_labels`;
      return rows[0]?.n || 0;
    },
  };
}

export function createAdjudicationService(deps = {}) {
  const store = deps.store !== undefined ? deps.store : neonStore();
  const getReport = deps.getReport || (async (kind, id) =>
    kind === "tier2" ? getTier2Scan(id) : getScan(id));
  const workspaces = deps.workspaces || workspaceService();
  const NO_DB = { ok: false, status: 503, error: "Adjudication storage is not configured (no DATABASE_URL)." };

  async function authorize(input) {
    // Workspace path: member+ and report shared in that workspace.
    if (input.workspaceId && input.workspaceToken) {
      const ws = await workspaces.getWorkspace(input.workspaceId, input.workspaceToken);
      if (!ws.ok) return null;
      if (!roleAtLeast(ws.me.role, "member")) return null;
      const shared = (ws.items || []).some((i) => i.kind === input.kind && i.refId === input.reportId);
      if (!shared) return null;
      return `workspace:${input.workspaceId}:${ws.me.id || ws.me.role}`;
    }
    // Report-token path: possession of the unguessable report id.
    if (input.reportToken && input.reportToken === input.reportId) return "report-token";
    return null;
  }

  async function labelFinding(input = {}) {
    if (!store) return NO_DB;
    const v = validateLabel(input);
    if (!v.ok) return { ok: false, status: 400, error: v.error };
    const actor = await authorize({ ...input, ...v.value });
    if (!actor) return { ok: false, status: 403,
      error: "Adjudication needs a workspace member token with this report shared, or the report token." };
    const report = await getReport(v.value.kind, v.value.reportId);
    const finding = report?.findings?.find((f) => f.id === v.value.findingId);
    if (!finding) return { ok: false, status: 404, error: "Finding not found in that persisted report." };
    const row = { id: randomBytes(12).toString("hex"), kind: v.value.kind,
      report_id: v.value.reportId, finding_id: v.value.findingId,
      label: v.value.label, downgrade_to: v.value.downgradeTo,
      note: v.value.note ? redactSecrets(v.value.note) : null, actor,
      snapshot: findingSnapshot(finding) };
    await store.upsert(row);
    const n = await store.count();
    return { ok: true, status: 201, label: v.value.label, findingId: v.value.findingId,
      totalLabels: n, retrainReady: n >= MIN_RETRAIN_LABELS,
      note: n >= MIN_RETRAIN_LABELS ? "Enough labels to attempt retrain comparison (lib/retrain.js)."
        : `${n}/${MIN_RETRAIN_LABELS} labels — no retrain claim until ${MIN_RETRAIN_LABELS}.` };
  }

  async function exportDataset() {
    if (!store) return NO_DB;
    const rows = await store.list(5000);
    return { ok: true, dataset: {
      kind: "bugfinder-creed-adjudicated-labels", version: 1,
      exportedAt: new Date().toISOString(), n: rows.length,
      note: "Human adjudications of real findings. confirmed=1, rejected=0, downgraded=1 with severity opinion. Snapshots are redacted; features match lib/ml/features.js.",
      labels: rows.map((r) => ({ kind: r.kind, reportId: r.report_id,
        findingId: r.finding_id, label: r.label, downgradeTo: r.downgrade_to,
        actorKind: String(r.actor).split(":")[0], snapshot: r.snapshot,
        createdAt: r.created_at })),
    } };
  }
  return { labelFinding, exportDataset };
}
export function adjudicationService() { return createAdjudicationService(); }
