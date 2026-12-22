// Phase 7C exploit-chain discovery: rule-based graph over findings +
// observations. A chain is a HYPOTHESIS assembled from cited findings —
// proofStatus is "observed" only when every step finding is confirmed,
// else "probable"; it is never "executed" unless the caller passes a
// lab-proof chain id (a labelled lab scenario that was actually run).
// Chains never create findings and never upgrade confidence: chain
// confidence = minimum step confidence.
import { redactSecrets } from "./redact.js";

const CONF = { informational: 0, candidate: 1, probable: 2, confirmed: 3 };
const CONF_NAME = ["informational", "candidate", "probable", "confirmed"];

function routeOf(f) {
  try { return new URL(f.url).pathname; } catch { return "/"; }
}
function paramNames(f) {
  try { return [...new URL(f.url).searchParams.keys()]; } catch { return []; }
}
// Redacted reproducible request: method + path + parameter NAMES only.
export function redactedRequest(f) {
  const params = paramNames(f);
  return `${f.method || "GET"} ${routeOf(f)}${params.length ? `?${params.map((p) => `${p}=<value>`).join("&")}` : ""}`;
}

// Graph: nodes route/identity/object/finding; edges finding->route,
// finding->identity (when evidence mentions an account), route->object
// (id-like path segment). Exported for report/debug; chains use it only
// for same-route/identity context, templates decide membership.
export function buildFindingGraph(findings = [], observations = {}) {
  const nodes = new Map(), edges = [];
  const add = (id, kind, label) => { if (!nodes.has(id)) nodes.set(id, { id, kind, label }); };
  for (const f of findings) {
    add(`finding:${f.id}`, "finding", f.checkId);
    add(`route:${routeOf(f)}`, "route", routeOf(f));
    edges.push({ from: `finding:${f.id}`, to: `route:${routeOf(f)}`, rel: "observed-on" });
    const seg = routeOf(f).split("/").find((s) => /^\d+$/.test(s) || /^[0-9a-f-]{16,}$/i.test(s));
    if (seg) { add(`object:${routeOf(f)}`, "object", routeOf(f));
      edges.push({ from: `route:${routeOf(f)}`, to: `object:${routeOf(f)}`, rel: "addresses-object" }); }
    if (/account|session|authenticated|identity/i.test(`${f.title} ${f.evidence}`)) {
      add("identity:test-account", "identity", "test account");
      edges.push({ from: `finding:${f.id}`, to: "identity:test-account", rel: "involves-identity" });
    }
  }
  for (const r of observations.internalRoutes || []) {
    add(`route:${r}`, "route", r);
    edges.push({ from: `route:${r}`, to: "identity:internal", rel: "internal-only" });
    add("identity:internal", "identity", "internal service");
  }
  return { nodes: [...nodes.values()], edges };
}

const has = (findings, re) => findings.filter((f) => re.test(f.checkId || ""));
const first = (findings, re) => has(findings, re)[0] || null;

// Each template: required finding groups (regexes) + optional observation
// gate. All groups must match distinct findings.
export const CHAIN_TEMPLATES = [
  { id: "redirect-csrf-phishing", title: "Open redirect + CSRF gap → trusted-domain phishing / account-action shape",
    groups: [/open-redirect/, /csrf/], impact: "A victim trusts the real domain in the link; the CSRF gap lets a cross-site request ride their session, so the pair can stage a convincing phishing hop into a state-changing action.",
    preconditions: ["Victim is authenticated", "State-changing endpoint reachable cross-site"] },
  { id: "idor-excessive-data-pii", title: "IDOR + excessive data exposure → bulk PII harvesting shape",
    groups: [/idor|authz\.horizontal/, /excessive-data/], impact: "Object-level access is not enforced and responses carry more fields than the UI needs, so enumerating ids harvests other users' personal data at scale.",
    preconditions: ["Two test accounts or one account + guessable ids", "Object ids enumerable/sequential or leaked"] },
  { id: "xss-session-cookie", title: "XSS + session cookie without HttpOnly → session theft shape",
    groups: [/xss/, /cookie\.httponly|session\.cookie-flags/], impact: "Script execution in the victim origin can read a non-HttpOnly session cookie and replay it from the attacker machine. (Shape only: no cookie was read or replayed by this engine.)",
    preconditions: ["Victim visits the XSS URL while authenticated", "Session cookie is the auth credential"] },
  { id: "ssrf-internal-route", title: "Blind SSRF canary + internal route observation → internal reach shape",
    groups: [/ssrf/], observation: "internalRoutes",
    impact: "The server can be made to fetch attacker-chosen URLs and internal-only routes exist in the surface, so SSRF may reach services never meant to be internet-facing.",
    preconditions: ["Internal route reachable from the app server", "No egress allowlist"] },
  { id: "mass-assignment-privilege", title: "Mass assignment + vertical authz gap → privilege escalation shape",
    groups: [/mass-assignment/, /authz\.vertical|bfla/], impact: "Privileged fields are bindable from client input and function-level authorization is missing, so a low-privilege account may promote itself.",
    preconditions: ["Low-privilege test account", "Privileged field name known/guessed from schema"] },
  { id: "host-header-reset-ato", title: "Host-header reset-link poisoning → account takeover shape",
    groups: [/host-header\.reset-link|host-header\.reflection/], observation: "resetRoute",
    impact: "Password-reset links are built from an attacker-controlled Host, so a victim's reset token can be delivered pointing at the attacker domain.",
    preconditions: ["Victim requests a reset after poisoning", "Reset token valid long enough to use"] },
  { id: "cache-poison-stored-xss", title: "Cache poisoning + stored XSS → mass victim delivery shape",
    groups: [/cache\.poisoning|cache\.unkeyed-header/, /xss\.stored|dom\.xss/],
    impact: "A stored script payload plus an unkeyed-header cache flaw can serve the payload to many visitors from a trusted URL, not just the account that stored it.",
    preconditions: ["Shared cache in front of the app", "Stored payload survives sanitisation"] },
];

export function discoverChains(findings = [], observations = {}, { labProofChainIds = [], maxChains = 10 } = {}) {
  const usable = (findings || []).filter((f) => (CONF[f.confidence] ?? 0) >= 1);
  const graph = buildFindingGraph(usable, observations);
  const chains = [];
  for (const t of CHAIN_TEMPLATES) {
    if (t.observation === "internalRoutes" && !(observations.internalRoutes || []).length) continue;
    if (t.observation === "resetRoute" && !observations.resetRoute &&
        !first(usable, /reset/)) continue;
    const steps = [], used = new Set();
    let ok = true;
    for (const re of t.groups) {
      const f = usable.find((x) => re.test(x.checkId || "") && !used.has(x.id));
      if (!f) { ok = false; break; }
      used.add(f.id);
      steps.push({ findingId: f.id, checkId: f.checkId, title: f.title,
        confidence: f.confidence, severity: f.severity, route: routeOf(f),
        request: redactedRequest(f),
        citation: `[${f.id}] ${f.checkId} on ${routeOf(f)}` });
    }
    if (!ok) continue;
    if (t.observation === "internalRoutes")
      steps.push({ findingId: null, checkId: "observation.internal-route",
        title: `Internal route observed: ${observations.internalRoutes[0]}`,
        confidence: "candidate", severity: "info", route: observations.internalRoutes[0],
        request: `GET ${observations.internalRoutes[0]} (not fetched — observation only)`,
        citation: `[observation] internal route ${observations.internalRoutes[0]}` });
    const minConf = Math.min(...steps.map((s) => CONF[s.confidence] ?? 0));
    const allConfirmed = steps.every((s) => s.confidence === "confirmed");
    chains.push({
      id: `chain-${t.id}`, template: t.id, title: t.title, steps,
      preconditions: t.preconditions, impact: t.impact,
      confidence: CONF_NAME[minConf],
      proofStatus: labProofChainIds.includes(t.id) ? "executed-in-lab"
        : allConfirmed ? "observed" : "probable",
      proofNote: labProofChainIds.includes(t.id)
        ? "Executed end-to-end only in the labelled lab scenario; not executed against this target."
        : "Assembled from cited findings; the chain itself was NOT executed against this target.",
      reproducibleSequence: steps.map((s, i) => `${i + 1}. ${s.request}  # ${s.citation}`),
      remediation: "Break any single link: fix the highest-confidence step first, then re-run discovery — the chain must disappear.",
    });
    if (chains.length >= maxChains) break;
  }
  return { chains, graph: { nodes: graph.nodes.length, edges: graph.edges.length },
    note: "Chains are hypotheses over cited findings (confidence = weakest step). No chain was executed against the target." };
}

// Lab scenario: synthetic labelled findings shaped like lab twins, used
// to prove discovery + executed-in-lab labelling without a real target.
export function labChainScenario() {
  const findings = [
    { id: "lab-xss", checkId: "tier2.xss.stored", title: "Stored XSS canary (lab)", severity: "high", confidence: "confirmed", url: "https://lab.example/lab/comments?body=<canary>", evidence: "canary stored" },
    { id: "lab-cookie", checkId: "cookie.httponly.missing", title: "Session cookie without HttpOnly (lab)", severity: "medium", confidence: "confirmed", url: "https://lab.example/lab/login", evidence: "session cookie flags" },
    { id: "lab-cache", checkId: "tier2.cache.poisoning", title: "Cache poisoning probable (lab)", severity: "high", confidence: "probable", url: "https://lab.example/lab/cache?bfc_cb=x", evidence: "canary served from cache" },
  ];
  return discoverChains(findings, {}, { labProofChainIds: ["xss-session-cookie"] });
}
export const cleanChainText = (s) => redactSecrets(String(s ?? ""));
