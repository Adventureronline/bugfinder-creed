// Phase 7A scope-policy snapshot + decision log. Every Tier 2 report
// carries an immutable snapshot of exactly what was authorized at run
// start (host, exclusions, check categories, budget, auth method +
// expiry, policy version) so a report can be audited later even after
// verification expires or policy changes. The decision log records
// allow/deny per check-instance with the reason — paths only, never
// query values, credentials or tokens.
import { createHash } from "node:crypto";
import { DENY_PATH_SEGMENTS, SENSITIVE_SUFFIXES } from "./scope.js";

export const SCOPE_POLICY_VERSION = "scope-policy-1.0.0";
export const MAX_POLICY_LOG_ENTRIES = 200;

function deepFreeze(obj) {
  if (obj && typeof obj === "object") {
    for (const v of Object.values(obj)) deepFreeze(v);
    Object.freeze(obj);
  }
  return obj;
}

// buildScopeSnapshot({ host, startPath, scopeInfo, verification,
//   categories, limits, auth, startedAt, rulesetVersion })
// categories: { checkType: enabledBool } actually requested this run.
// auth: { method: 'none'|'headers'|'auth-flow'|'headers+auth-flow',
//         aHeaderNames, bHeaderNames, accounts } — names/labels only.
export function buildScopeSnapshot({
  host, startPath = "/", scopeInfo = null, verification = null,
  categories = {}, limits = {}, auth = {}, startedAt = null,
  rulesetVersion = null,
} = {}) {
  const program = scopeInfo?.type === "program";
  const snapshot = {
    policyVersion: SCOPE_POLICY_VERSION,
    rulesetVersion,
    capturedAt: startedAt || new Date().toISOString(),
    host,
    startPath,
    authorization: program
      ? { type: "program", program: scopeInfo.program || null,
          automationAllowed: scopeInfo.automationAllowed === true,
          attested: scopeInfo.attested === true }
      : { type: "ownership-verified",
          verificationStatus: verification?.status || null,
          verificationExpiresAt: verification?.expiresAt ||
            verification?.expires_at || null },
    exclusions: {
      exactHostOnly: true,
      schemes: ["http", "https"],
      ports: [80, 443],
      denylistedPathSegments: [...DENY_PATH_SEGMENTS].sort(),
      sensitiveSuffixes: [...SENSITIVE_SUFFIXES],
      privateLoopbackMetadataHosts: "denied",
      embeddedCredentials: "denied",
      designatedExactUrlDenylistExceptions:
        "only user-designated URLs behind their own opt-ins (logout, workflow steps, race/upload/cache/xxe endpoints); every other rule still applies",
    },
    categories: { ...categories },
    budget: {
      maxRequests: limits.maxRequests ?? null,
      maxDurationMs: limits.maxDurationMs ?? null,
      minIntervalMs: limits.minIntervalMs ?? null,
      maxCrawlPages: limits.maxCrawlPages ?? null,
      maxCrawlDepth: limits.maxCrawlDepth ?? null,
    },
    auth: {
      method: auth.method || "none",
      aHeaderNames: [...(auth.aHeaderNames || [])],
      bHeaderNames: [...(auth.bHeaderNames || [])],
      authFlowAccounts: auth.accounts || 0,
      credentialsStored: false,
    },
  };
  snapshot.snapshotHash = createHash("sha256")
    .update(JSON.stringify(snapshot)).digest("hex").slice(0, 16);
  return deepFreeze(snapshot);
}

// Append-only policy decision log (allow/deny per check-instance).
// Reasons are truncated; targets are path-only by construction at
// call sites, and query strings are stripped here as defence in depth.
export function createPolicyLog(cap = MAX_POLICY_LOG_ENTRIES) {
  const entries = [];
  let truncated = 0;
  return {
    record({ check, target, decision, reason }) {
      if (entries.length >= cap) { truncated++; return; }
      entries.push({
        check: String(check || "unknown").slice(0, 40),
        target: String(target || "-").split("?")[0].slice(0, 200),
        decision: decision === "deny" ? "deny" : "allow",
        reason: String(reason || "").slice(0, 240),
      });
    },
    summary() {
      return {
        entries: [...entries],
        allowed: entries.filter((e) => e.decision === "allow").length,
        denied: entries.filter((e) => e.decision === "deny").length,
        truncated,
      };
    },
  };
}
