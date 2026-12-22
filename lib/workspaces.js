// Team workspaces (Phase 4C).
//
// Token-based sharing consistent with the rest of the app (API keys,
// monitor manage tokens, verification tokens): there are NO user
// accounts or passwords. Creating a workspace mints an owner token;
// inviting someone mints a member token with a role. Every token is
// shown exactly once and only its sha256 hash is stored. Whoever
// holds a token acts with that member's role — treat tokens like
// passwords and share them over a channel you trust. There is no
// SSO and no email invite; revoking a member kills their token.
//
// Roles: viewer = read-only; member = read + attach/remove shared
// items; owner = member + invite/revoke members. A workspace always
// keeps at least one active owner (the last owner cannot be revoked).
//
// Shared items reference existing persisted artifacts (Tier 1 scan,
// Tier 2 report, monitor) by id; summaries are joined at read time
// from the stored reports, never copied into the workspace.
//
// The service is dependency-injected (store/summary/audit/now) so the
// lifecycle + role matrix are unit-tested with mocks — no DB/network.
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
import { getDb, getScan, getTier2Scan } from "./store.js";
import { hashIp } from "./monitors.js";
import { audit } from "./verify.js";
import { redactSecrets } from "./redact.js";

export const WORKSPACE_TOKEN_PREFIX = "bfc_ws_";
export const WORKSPACE_TOKEN_RE = /^bfc_ws_[a-f0-9]{48}$/;
export const WORKSPACE_ID_RE = /^[a-f0-9]{24}$/;
export const ROLES = ["owner", "member", "viewer"];
export const ROLE_RANK = { viewer: 1, member: 2, owner: 3 };
export const ITEM_KINDS = ["scan", "tier2", "monitor"];
export const MAX_WORKSPACES_PER_IP_PER_DAY = 5;
export const MAX_MEMBERS_PER_WORKSPACE = 50;
export const MAX_ITEMS_PER_WORKSPACE = 200;
export const ACTIVITY_LIMIT = 50;

const NO_DB = {
  ok: false, status: 503,
  error: "Workspaces need server persistence (DATABASE_URL), which is not configured on this deployment. Scanning is unaffected.",
};
// Unknown workspace, wrong token, revoked token and malformed token
// are deliberately indistinguishable — no oracle for probing ids.
const DENIED = {
  ok: false, status: 403,
  error: "Workspace access denied. Check the workspace id and your workspace token (Authorization: Bearer bfc_ws_…).",
};

export function workspacesConfigured() {
  return Boolean(getDb());
}

export function generateWorkspaceToken() {
  return WORKSPACE_TOKEN_PREFIX + randomBytes(24).toString("hex");
}

export function hashWorkspaceToken(token) {
  return createHash("sha256").update(String(token)).digest("hex");
}

export function isWorkspaceTokenFormat(token) {
  return typeof token === "string" && WORKSPACE_TOKEN_RE.test(token.trim());
}

export function tokenDisplayPrefix(token) {
  return isWorkspaceTokenFormat(token)
    ? `${WORKSPACE_TOKEN_PREFIX}${token.trim().slice(WORKSPACE_TOKEN_PREFIX.length, WORKSPACE_TOKEN_PREFIX.length + 6)}…`
    : null;
}

export function roleAtLeast(role, minimum) {
  return (ROLE_RANK[role] || 0) >= (ROLE_RANK[minimum] || 99);
}

// What each role may do — single source for API checks + UI badges.
export function permissionsFor(role) {
  return {
    read: roleAtLeast(role, "viewer"),
    addItems: roleAtLeast(role, "member"),
    removeItems: roleAtLeast(role, "member"),
    inviteMembers: roleAtLeast(role, "owner"),
    revokeMembers: roleAtLeast(role, "owner"),
  };
}

function sanitizeText(value, max = 80) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") return undefined;
  const clean = redactSecrets(value.replace(/[\u0000-\u001f\u007f]/g, " ")).trim().slice(0, max);
  return clean || null;
}

// Public shapes: never token_hash, never creator IP hash.
export function publicWorkspace(row) {
  if (!row) return null;
  return { id: row.id, name: row.name, createdAt: row.created_at || null };
}

export function publicMember(row) {
  if (!row) return null;
  return {
    id: row.id,
    workspaceId: row.workspace_id,
    role: row.role,
    prefix: row.prefix,
    label: row.label || null,
    createdAt: row.created_at || null,
    revoked: Boolean(row.revoked),
  };
}

export function publicItem(row, summary = null, addedByLabel = null) {
  if (!row) return null;
  return {
    id: row.id,
    workspaceId: row.workspace_id,
    kind: row.kind,
    refId: row.ref_id,
    label: row.label || null,
    addedBy: row.added_by || null,
    addedByLabel,
    createdAt: row.created_at || null,
    summary,
  };
}

export function publicActivity(row) {
  if (!row) return null;
  return {
    id: row.id,
    action: row.action,
    actorMemberId: row.actor_member_id || null,
    actorLabel: row.actor_label || null,
    detail: row.detail || null,
    createdAt: row.created_at || null,
  };
}

// Severity counts for a stored report's findings (scan + tier2 share
// the finding shape). Titles/hosts only — no evidence leaves here.
export function reportSummary(kind, refId, report) {
  if (!report) return null;
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of report.findings || [])
    if (f?.severity in counts) counts[f.severity]++;
  const host = report.target?.host || null;
  return {
    available: true,
    kind,
    refId,
    title: host ? `${kind === "tier2" ? "Tier 2 report" : "Tier 1 scan"} — ${host}` : `${kind} ${refId}`,
    host,
    startedAt: report.startedAt || null,
    rulesetVersion: report.rulesetVersion || null,
    findingCounts: counts,
    totalFindings: (report.findings || []).length,
    href: kind === "tier2" ? `/tier2/${refId}` : `/scan/${refId}`,
  };
}

export function monitorSummary(refId, row) {
  if (!row) return null;
  return {
    available: true,
    kind: "monitor",
    refId,
    title: `Monitor — ${row.host}`,
    host: row.host,
    url: row.url,
    active: Boolean(row.active),
    cadenceHours: Number(row.cadence_hours) || null,
    lastRunAt: row.last_run_at || null,
    lastScanId: row.last_scan_id || null,
    lastDiffCounts: row.last_diff?.counts || null,
    href: "/monitor",
  };
}

// Default summary lookup against persisted artifacts. A monitor row
// lives in its own table; a missing table/row is "not found", never
// an exception leaking DB detail.
async function defaultSummary(kind, refId) {
  if (kind === "scan") return reportSummary(kind, refId, await getScan(refId));
  if (kind === "tier2") return reportSummary(kind, refId, await getTier2Scan(refId));
  if (kind === "monitor") {
    const db = getDb();
    if (!db) return null;
    try {
      const rows = await db`SELECT id, host, url, active, cadence_hours,
        last_run_at, last_scan_id, last_diff FROM monitors WHERE id = ${refId} LIMIT 1`;
      return monitorSummary(refId, rows[0] || null);
    } catch { return null; }
  }
  return null;
}

// ---- Default Neon-backed store -------------------------------------
let workspaceSchemaReady = null;
async function ensureWorkspaceSchema(db) {
  if (!workspaceSchemaReady) {
    workspaceSchemaReady = (async () => {
      await db`CREATE TABLE IF NOT EXISTS workspaces (
        id text PRIMARY KEY,
        name text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        creator_ip_hash text
      )`;
      await db`CREATE INDEX IF NOT EXISTS workspaces_creator_idx
        ON workspaces (creator_ip_hash, created_at DESC)`;
      await db`CREATE TABLE IF NOT EXISTS workspace_members (
        id text PRIMARY KEY,
        workspace_id text NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        role text NOT NULL CHECK (role IN ('owner','member','viewer')),
        token_hash text NOT NULL UNIQUE,
        prefix text NOT NULL,
        label text,
        created_at timestamptz NOT NULL DEFAULT now(),
        revoked boolean NOT NULL DEFAULT false
      )`;
      await db`CREATE INDEX IF NOT EXISTS workspace_members_ws_idx
        ON workspace_members (workspace_id, created_at)`;
      await db`CREATE TABLE IF NOT EXISTS workspace_items (
        id text PRIMARY KEY,
        workspace_id text NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        kind text NOT NULL CHECK (kind IN ('scan','tier2','monitor')),
        ref_id text NOT NULL,
        added_by text,
        label text,
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (workspace_id, kind, ref_id)
      )`;
      await db`CREATE INDEX IF NOT EXISTS workspace_items_ws_idx
        ON workspace_items (workspace_id, created_at DESC)`;
      await db`CREATE TABLE IF NOT EXISTS workspace_activity (
        id text PRIMARY KEY,
        workspace_id text NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        actor_member_id text,
        actor_label text,
        action text NOT NULL,
        detail text,
        created_at timestamptz NOT NULL DEFAULT now()
      )`;
      await db`CREATE INDEX IF NOT EXISTS workspace_activity_ws_idx
        ON workspace_activity (workspace_id, created_at DESC)`;
    })();
    workspaceSchemaReady.catch(() => { workspaceSchemaReady = null; });
  }
  return workspaceSchemaReady;
}

function neonWorkspaceStore() {
  const db = getDb();
  if (!db) return null;
  const one = async (rows) => rows[0] || null;
  return {
    async countCreatedByIpSince(ipHash, sinceIso) {
      await ensureWorkspaceSchema(db);
      const rows = await db`SELECT count(*)::int AS n FROM workspaces
        WHERE creator_ip_hash = ${ipHash} AND created_at >= ${sinceIso}`;
      return rows[0].n;
    },
    async insertWorkspace(row) {
      await ensureWorkspaceSchema(db);
      await db`INSERT INTO workspaces (id, name, created_at, creator_ip_hash)
        VALUES (${row.id}, ${row.name}, ${row.created_at}, ${row.creator_ip_hash})`;
      return one(await db`SELECT * FROM workspaces WHERE id = ${row.id} LIMIT 1`);
    },
    async deleteWorkspace(id) {
      await ensureWorkspaceSchema(db);
      await db`DELETE FROM workspaces WHERE id = ${id}`;
    },
    async getWorkspace(id) {
      await ensureWorkspaceSchema(db);
      return one(await db`SELECT * FROM workspaces WHERE id = ${id} LIMIT 1`);
    },
    async insertMember(row) {
      await ensureWorkspaceSchema(db);
      await db`INSERT INTO workspace_members
        (id, workspace_id, role, token_hash, prefix, label, created_at, revoked)
        VALUES (${row.id}, ${row.workspace_id}, ${row.role}, ${row.token_hash},
                ${row.prefix}, ${row.label}, ${row.created_at}, false)`;
      return one(await db`SELECT * FROM workspace_members WHERE id = ${row.id} LIMIT 1`);
    },
    async getMemberByTokenHash(tokenHash) {
      await ensureWorkspaceSchema(db);
      return one(await db`SELECT * FROM workspace_members WHERE token_hash = ${tokenHash} LIMIT 1`);
    },
    async listMembers(workspaceId) {
      await ensureWorkspaceSchema(db);
      return db`SELECT * FROM workspace_members
        WHERE workspace_id = ${workspaceId} ORDER BY created_at ASC`;
    },
    async getMember(workspaceId, memberId) {
      await ensureWorkspaceSchema(db);
      return one(await db`SELECT * FROM workspace_members
        WHERE workspace_id = ${workspaceId} AND id = ${memberId} LIMIT 1`);
    },
    async revokeMember(workspaceId, memberId) {
      await ensureWorkspaceSchema(db);
      await db`UPDATE workspace_members SET revoked = true
        WHERE workspace_id = ${workspaceId} AND id = ${memberId}`;
      return this.getMember(workspaceId, memberId);
    },
    async insertItem(row) {
      await ensureWorkspaceSchema(db);
      await db`INSERT INTO workspace_items
        (id, workspace_id, kind, ref_id, added_by, label, created_at)
        VALUES (${row.id}, ${row.workspace_id}, ${row.kind}, ${row.ref_id},
                ${row.added_by}, ${row.label}, ${row.created_at})`;
      return one(await db`SELECT * FROM workspace_items WHERE id = ${row.id} LIMIT 1`);
    },
    async listItems(workspaceId) {
      await ensureWorkspaceSchema(db);
      return db`SELECT * FROM workspace_items
        WHERE workspace_id = ${workspaceId} ORDER BY created_at DESC`;
    },
    async findItem(workspaceId, kind, refId) {
      await ensureWorkspaceSchema(db);
      return one(await db`SELECT * FROM workspace_items
        WHERE workspace_id = ${workspaceId} AND kind = ${kind} AND ref_id = ${refId} LIMIT 1`);
    },
    async getItem(workspaceId, itemId) {
      await ensureWorkspaceSchema(db);
      return one(await db`SELECT * FROM workspace_items
        WHERE workspace_id = ${workspaceId} AND id = ${itemId} LIMIT 1`);
    },
    async deleteItem(workspaceId, itemId) {
      await ensureWorkspaceSchema(db);
      await db`DELETE FROM workspace_items
        WHERE workspace_id = ${workspaceId} AND id = ${itemId}`;
    },
    async insertActivity(row) {
      await ensureWorkspaceSchema(db);
      await db`INSERT INTO workspace_activity
        (id, workspace_id, actor_member_id, actor_label, action, detail, created_at)
        VALUES (${row.id}, ${row.workspace_id}, ${row.actor_member_id},
                ${row.actor_label}, ${row.action}, ${row.detail}, ${row.created_at})`;
      return one(await db`SELECT * FROM workspace_activity WHERE id = ${row.id} LIMIT 1`);
    },
    async listActivity(workspaceId, limit = ACTIVITY_LIMIT) {
      await ensureWorkspaceSchema(db);
      return db`SELECT * FROM workspace_activity
        WHERE workspace_id = ${workspaceId}
        ORDER BY created_at DESC LIMIT ${limit}`;
    },
  };
}

// ---- Service (injectable for tests) --------------------------------
export function createWorkspaceService(deps = {}) {
  const store = deps.store !== undefined ? deps.store : neonWorkspaceStore();
  const summaryFn = deps.summaryFn || defaultSummary;
  const auditFn = deps.auditFn || audit;
  const nowFn = deps.nowFn || (() => Date.now());
  const nowIso = () => new Date(nowFn()).toISOString();

  async function recordActivity(workspaceId, actor, action, detail) {
    // Activity is best-effort bookkeeping; a failure here must not
    // undo the action it describes. Detail never carries tokens.
    try {
      await store.insertActivity({
        id: randomBytes(12).toString("hex"),
        workspace_id: workspaceId,
        actor_member_id: actor?.id || null,
        actor_label: actor?.label || null,
        action,
        detail: detail ? String(detail).slice(0, 300) : null,
        created_at: nowIso(),
      });
    } catch (e) {
      console.error("workspace activity failed:", e?.name || "Error");
    }
  }

  // Authenticate a workspace token against one workspace. Returns
  // { workspace, member } or null — every failure looks the same.
  async function authenticate(workspaceId, token) {
    if (typeof workspaceId !== "string" || !WORKSPACE_ID_RE.test(workspaceId)) return null;
    if (!isWorkspaceTokenFormat(token)) return null;
    const member = await store.getMemberByTokenHash(hashWorkspaceToken(token.trim()));
    if (!member || member.workspace_id !== workspaceId || member.revoked) return null;
    // Constant-time confirmation on top of the indexed hash lookup.
    const hashOk = timingSafeEqual(
      Buffer.from(hashWorkspaceToken(token.trim()), "hex"),
      Buffer.from(String(member.token_hash).padEnd(64, "0").slice(0, 64), "hex"));
    if (!hashOk) return null;
    const workspace = await store.getWorkspace(workspaceId);
    if (!workspace) return null;
    return { workspace, member };
  }

  function requireRole(member, minimum, actionLabel) {
    if (roleAtLeast(member.role, minimum)) return null;
    return {
      ok: false, status: 403,
      error: `Your role (${member.role}) cannot ${actionLabel}. This needs ${minimum} or above.`,
      role: member.role,
    };
  }

  async function createWorkspace(input = {}, { ip = "local", requestId = null } = {}) {
    if (!store) return NO_DB;
    const name = sanitizeText(input.name, 80);
    if (!name) return { ok: false, status: 400, error: "name is required (at most 80 characters)." };
    const ownerLabel = sanitizeText(input.ownerLabel, 80);
    if (ownerLabel === undefined)
      return { ok: false, status: 400, error: "ownerLabel must be a string of at most 80 characters." };
    try {
      const ipHash = hashIp(ip);
      const since = new Date(nowFn() - 24 * 3600_000).toISOString();
      const created = await store.countCreatedByIpSince(ipHash, since);
      if (created >= MAX_WORKSPACES_PER_IP_PER_DAY)
        return { ok: false, status: 429, error: `Rate limit: ${MAX_WORKSPACES_PER_IP_PER_DAY} workspaces/day per IP.`, rateLimit: { limit: MAX_WORKSPACES_PER_IP_PER_DAY, remaining: 0, resetSeconds: 24 * 3600 } };
      const workspace = await store.insertWorkspace({
        id: randomBytes(12).toString("hex"),
        name, created_at: nowIso(), creator_ip_hash: ipHash,
      });
      const token = generateWorkspaceToken();
      let owner;
      try {
        owner = await store.insertMember({
          id: randomBytes(12).toString("hex"),
          workspace_id: workspace.id, role: "owner",
          token_hash: hashWorkspaceToken(token),
          prefix: tokenDisplayPrefix(token),
          label: ownerLabel || "Owner",
          created_at: nowIso(), revoked: false,
        });
      } catch (e) {
        // No owner token = inaccessible workspace; don't leave it behind.
        try { await store.deleteWorkspace(workspace.id); } catch { /* ignore */ }
        throw e;
      }
      await recordActivity(workspace.id, owner, "workspace.create",
        `Workspace "${name}" created by ${owner.label} (owner)`);
      await auditFn(null, "workspace.create",
        `workspace ${workspace.id} owner=${owner.id}${requestId ? ` req=${requestId}` : ""}`);
      return {
        ok: true, status: 201,
        workspace: publicWorkspace(workspace),
        me: publicMember(owner),
        permissions: permissionsFor("owner"),
        // Shown exactly once; only the hash is stored.
        ownerToken: token,
        note: "Save this owner token now — it is shown once. Only its hash is stored; a lost owner token cannot be recovered. Anyone holding it has full owner access.",
        rateLimit: { limit: MAX_WORKSPACES_PER_IP_PER_DAY, remaining: MAX_WORKSPACES_PER_IP_PER_DAY - created - 1, resetSeconds: 24 * 3600 },
      };
    } catch (e) {
      console.error("workspace create failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "Workspace storage is unavailable right now. Try again in a moment." };
    }
  }

  async function itemsWithSummaries(workspaceId, members) {
    const items = await store.listItems(workspaceId);
    const labelById = new Map(members.map((m) => [m.id, m.label || m.prefix]));
    const out = [];
    for (const item of items) {
      let summary = null;
      try { summary = await summaryFn(item.kind, item.ref_id); } catch { summary = null; }
      out.push(publicItem(item,
        summary || { available: false, kind: item.kind, refId: item.ref_id,
          title: "Shared report no longer available (deleted or never persisted)",
          href: item.kind === "tier2" ? `/tier2/${item.ref_id}`
            : item.kind === "scan" ? `/scan/${item.ref_id}` : "/monitor" },
        labelById.get(item.added_by) || null));
    }
    return out;
  }

  async function getWorkspace(workspaceId, token) {
    if (!store) return NO_DB;
    try {
      const auth = await authenticate(workspaceId, token);
      if (!auth) return DENIED;
      const members = await store.listMembers(workspaceId);
      const [items, activity] = await Promise.all([
        itemsWithSummaries(workspaceId, members),
        store.listActivity(workspaceId, ACTIVITY_LIMIT),
      ]);
      return {
        ok: true,
        workspace: publicWorkspace(auth.workspace),
        me: publicMember(auth.member),
        permissions: permissionsFor(auth.member.role),
        members: members.map(publicMember),
        items,
        activity: activity.map(publicActivity),
      };
    } catch (e) {
      console.error("workspace get failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "Workspace storage is unavailable right now." };
    }
  }

  async function listItems(workspaceId, token) {
    if (!store) return NO_DB;
    try {
      const auth = await authenticate(workspaceId, token);
      if (!auth) return DENIED;
      const members = await store.listMembers(workspaceId);
      return {
        ok: true,
        me: publicMember(auth.member),
        permissions: permissionsFor(auth.member.role),
        items: await itemsWithSummaries(workspaceId, members),
      };
    } catch (e) {
      console.error("workspace items failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "Workspace storage is unavailable right now." };
    }
  }

  // Invite = mint a new member token (owner only). No email is sent;
  // the owner shares the token themselves, shown exactly once here.
  async function inviteMember(workspaceId, token, input = {}, { requestId = null } = {}) {
    if (!store) return NO_DB;
    try {
      const auth = await authenticate(workspaceId, token);
      if (!auth) return DENIED;
      const denied = requireRole(auth.member, "owner", "invite members");
      if (denied) return denied;
      const role = typeof input.role === "string" ? input.role.trim().toLowerCase() : "";
      if (!ROLES.includes(role))
        return { ok: false, status: 400, error: `role must be one of: ${ROLES.join(", ")}.` };
      const label = sanitizeText(input.label, 80);
      if (label === undefined)
        return { ok: false, status: 400, error: "label must be a string of at most 80 characters." };
      const members = await store.listMembers(workspaceId);
      if (members.filter((m) => !m.revoked).length >= MAX_MEMBERS_PER_WORKSPACE)
        return { ok: false, status: 409, error: `Member cap reached (${MAX_MEMBERS_PER_WORKSPACE} active members). Revoke someone first.` };
      const memberToken = generateWorkspaceToken();
      const member = await store.insertMember({
        id: randomBytes(12).toString("hex"),
        workspace_id: workspaceId, role,
        token_hash: hashWorkspaceToken(memberToken),
        prefix: tokenDisplayPrefix(memberToken),
        label: label || role,
        created_at: nowIso(), revoked: false,
      });
      await recordActivity(workspaceId, auth.member, "member.invite",
        `${auth.member.label || "Owner"} invited ${member.label} as ${role} (${member.prefix})`);
      await auditFn(null, "workspace.member.invite",
        `workspace ${workspaceId} member=${member.id} role=${role}${requestId ? ` req=${requestId}` : ""}`);
      return {
        ok: true, status: 201,
        member: publicMember(member),
        // Shown exactly once; only the hash is stored.
        memberToken,
        note: `Share this ${role} token with ${member.label} over a trusted channel — it is shown once, only its hash is stored, and there is no email invite. Revoke the member to kill it.`,
      };
    } catch (e) {
      console.error("workspace invite failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "Workspace storage is unavailable right now." };
    }
  }

  async function revokeMember(workspaceId, token, memberId, { requestId = null } = {}) {
    if (!store) return NO_DB;
    try {
      const auth = await authenticate(workspaceId, token);
      if (!auth) return DENIED;
      const denied = requireRole(auth.member, "owner", "revoke members");
      if (denied) return denied;
      const target = typeof memberId === "string"
        ? await store.getMember(workspaceId, memberId) : null;
      if (!target) return { ok: false, status: 404, error: "Member not found in this workspace." };
      if (target.revoked)
        return { ok: true, alreadyRevoked: true, member: publicMember(target) };
      if (target.role === "owner") {
        const members = await store.listMembers(workspaceId);
        const activeOwners = members.filter((m) => m.role === "owner" && !m.revoked);
        if (activeOwners.length <= 1)
          return { ok: false, status: 409, error: "Cannot revoke the last active owner — invite another owner first, or the workspace becomes inaccessible." };
      }
      const updated = await store.revokeMember(workspaceId, memberId);
      await recordActivity(workspaceId, auth.member, "member.revoke",
        `${auth.member.label || "Owner"} revoked ${target.label || target.prefix} (${target.role})`);
      await auditFn(null, "workspace.member.revoke",
        `workspace ${workspaceId} member=${target.id} role=${target.role}${requestId ? ` req=${requestId}` : ""}`);
      return { ok: true, revoked: true, member: publicMember(updated) };
    } catch (e) {
      console.error("workspace revoke failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "Workspace storage is unavailable right now." };
    }
  }

  async function addItem(workspaceId, token, input = {}, { requestId = null } = {}) {
    if (!store) return NO_DB;
    try {
      const auth = await authenticate(workspaceId, token);
      if (!auth) return DENIED;
      const denied = requireRole(auth.member, "member", "add shared items");
      if (denied) return denied;
      const kind = typeof input.kind === "string" ? input.kind.trim().toLowerCase() : "";
      if (!ITEM_KINDS.includes(kind))
        return { ok: false, status: 400, error: `kind must be one of: ${ITEM_KINDS.join(", ")}.` };
      const refId = typeof input.refId === "string" ? input.refId.trim().toLowerCase() : "";
      if (!/^[a-f0-9]{8,64}$/.test(refId))
        return { ok: false, status: 400, error: "refId must be a persisted report/monitor id (hex). Paste the report link or its id." };
      const label = sanitizeText(input.label, 120);
      if (label === undefined)
        return { ok: false, status: 400, error: "label must be a string of at most 120 characters." };
      const existing = await store.findItem(workspaceId, kind, refId);
      if (existing)
        return { ok: false, status: 409, error: "That report is already shared in this workspace.", item: publicItem(existing) };
      const items = await store.listItems(workspaceId);
      if (items.length >= MAX_ITEMS_PER_WORKSPACE)
        return { ok: false, status: 409, error: `Item cap reached (${MAX_ITEMS_PER_WORKSPACE} shared items). Remove something first.` };
      // The referenced artifact must actually be persisted — sharing a
      // dangling id helps nobody and browser-local reports have no
      // server copy to show teammates.
      const summary = await summaryFn(kind, refId).catch(() => null);
      if (!summary)
        return { ok: false, status: 404, error: `No persisted ${kind} found with that id. Only server-persisted reports/monitors can be shared (browser-local reports cannot).` };
      const item = await store.insertItem({
        id: randomBytes(12).toString("hex"),
        workspace_id: workspaceId, kind, ref_id: refId,
        added_by: auth.member.id, label,
        created_at: nowIso(),
      });
      await recordActivity(workspaceId, auth.member, "item.add",
        `${auth.member.label || auth.member.role} shared ${kind} ${refId.slice(0, 8)}…${summary.host ? ` (${summary.host})` : ""}`);
      await auditFn(null, "workspace.item.add",
        `workspace ${workspaceId} kind=${kind} ref=${refId.slice(0, 8)}${requestId ? ` req=${requestId}` : ""}`);
      return {
        ok: true, status: 201,
        item: publicItem(item, summary, auth.member.label || auth.member.prefix),
      };
    } catch (e) {
      console.error("workspace add item failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "Workspace storage is unavailable right now." };
    }
  }

  async function removeItem(workspaceId, token, itemId, { requestId = null } = {}) {
    if (!store) return NO_DB;
    try {
      const auth = await authenticate(workspaceId, token);
      if (!auth) return DENIED;
      const denied = requireRole(auth.member, "member", "remove shared items");
      if (denied) return denied;
      const item = typeof itemId === "string"
        ? await store.getItem(workspaceId, itemId) : null;
      if (!item) return { ok: false, status: 404, error: "Shared item not found in this workspace." };
      await store.deleteItem(workspaceId, itemId);
      await recordActivity(workspaceId, auth.member, "item.remove",
        `${auth.member.label || auth.member.role} removed ${item.kind} ${String(item.ref_id).slice(0, 8)}…`);
      await auditFn(null, "workspace.item.remove",
        `workspace ${workspaceId} kind=${item.kind} ref=${String(item.ref_id).slice(0, 8)}${requestId ? ` req=${requestId}` : ""}`);
      return { ok: true, deleted: true, itemId: item.id, kind: item.kind, refId: item.ref_id };
    } catch (e) {
      console.error("workspace remove item failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "Workspace storage is unavailable right now." };
    }
  }

  return { createWorkspace, getWorkspace, listItems, inviteMember, revokeMember, addItem, removeItem };
}

export function workspaceService() {
  return createWorkspaceService();
}
