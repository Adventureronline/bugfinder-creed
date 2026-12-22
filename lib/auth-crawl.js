// Phase 7A stateful authenticated crawl + authorization matrix.
//
// Auth crawl: after auth-flow login (cookie jar) or with supplied
// test-account headers, crawl per identity (unauth / A / B) with the
// session attached, absorbing Set-Cookie into the jar. Logout-shaped
// links are NEVER followed (they would destroy the session and are
// denylisted anyway); session expiry (redirect to login / login form
// reappearing / 401 on a previously-authenticated route) is detected
// and recorded, and that identity's later evidence is labelled
// unauthenticated. Per-role route profiles are compared.
//
// Authorization matrix: identities unauth/A/B x object endpoints x
// GET. Bodies compared in memory only (status/size/sha256 stored).
// Horizontal = cross-account reads owner-like object; vertical =
// unauthenticated reads an auth-expected object, or a non-admin
// identity reads an admin-shaped endpoint owner-like. Probable only:
// the tester confirms with their own accounts.
import { createHash } from "node:crypto";
import { finding } from "./checks.js";
import { summarizeResponse, bodySimilarity } from "./idor.js";
import { getSetCookies, discoverLoginForm } from "./auth-flow.js";

export const MAX_AUTH_CRAWL_PAGES = 10; // per identity
export const MAX_AUTHZ_ENDPOINTS = 6;
const LOGOUT_RE = /(?:^|[/_-])(?:logout|log-out|signout|sign-out|sign-off)(?:[/_?#.-]|$)/i;
const LOGIN_RE = /(?:^|[/_-])(?:login|log-in|signin|sign-in)(?:[/_?#.-]|$)/i;
const ADMIN_RE = /(?:^|\/)(?:admin|manage|management|settings|billing|users|roles)(?:\/|$)/i;

export function isLogoutUrl(rawUrl) {
  try { return LOGOUT_RE.test(new URL(rawUrl).pathname); }
  catch { return LOGOUT_RE.test(String(rawUrl || "")); }
}
export function isLoginUrl(rawUrl) {
  try { return LOGIN_RE.test(new URL(rawUrl).pathname); }
  catch { return false; }
}

// Session expiry signals on a response fetched WITH a session.
export function detectSessionExpiry({ status = 0, location = null, body = "", url = "" } = {}) {
  if (status === 401) return { expired: true, reason: "HTTP 401 with session attached" };
  if ([301, 302, 303, 307, 308].includes(status) && location && isLoginUrl(new URL(location, url || "https://x.invalid").toString()))
    return { expired: true, reason: "redirect to login page with session attached" };
  if (status === 200 && !isLoginUrl(url) && discoverLoginForm(String(body || ""), url || "https://x.invalid/"))
    return { expired: true, reason: "login form served on a non-login route with session attached" };
  return { expired: false, reason: null };
}

const pathOf = (u) => { try { return new URL(u).pathname; } catch { return "-"; } };
const sha = (s) => createHash("sha256").update(String(s ?? "")).digest("hex");

// identities: [{ label: 'unauth'|'A'|'B', headers?, jar? }]
// request: engine choke-point. extractLinks: (body,url,host)->{urls}
// isCrawlable: (url,host)->bool
export async function runStatefulCrawl({
  request, seedUrls = [], identities = [], host,
  extractLinks, isCrawlable, maxPagesPerIdentity = MAX_AUTH_CRAWL_PAGES,
} = {}) {
  const profiles = [];
  const coverage = [];
  for (const identity of identities) {
    const queue = [...new Set(seedUrls)].filter((u) => !isLogoutUrl(u));
    const visited = new Set();
    const routes = [];
    let sessionExpired = false, expiryReason = null, logoutLinksSkipped = 0;
    while (queue.length && routes.length < maxPagesPerIdentity) {
      const url = queue.shift();
      const norm = url.replace(/\/$/, "") || url;
      if (visited.has(norm)) continue;
      visited.add(norm);
      if (isLogoutUrl(url)) { logoutLinksSkipped++; continue; }
      const headers = identity.jar
        ? identity.jar.authHeadersFor(url)
        : { ...(identity.headers || {}) };
      const res = await request(url, { headers, followRedirects: false,
        replayCheck: "authCrawl", replayIdentity: identity.label });
      if (!res) break;
      if (res.denied || res.error) {
        routes.push({ path: pathOf(url), status: 0,
          outcome: res.denied ? "scope-denied" : "transport-error" });
        continue;
      }
      if (identity.jar) identity.jar.absorb(getSetCookies(res.headers), res.url || url);
      const location = res.location || res.headers?.get?.("location") || null;
      const expiry = identity.label !== "unauth" && !sessionExpired
        ? detectSessionExpiry({ status: res.status, location, body: res.body, url })
        : { expired: false };
      if (expiry.expired) { sessionExpired = true; expiryReason = expiry.reason; }
      const authenticated = identity.label !== "unauth" && !sessionExpired &&
        res.status === 200 && !isLoginUrl(url);
      routes.push({ path: pathOf(url), status: res.status,
        bodySha256: sha(res.body), bodyLength: res.size ?? Buffer.byteLength(String(res.body || "")),
        authenticated,
        ...(location ? { redirectPath: pathOf(new URL(location, url).toString()) } : {}) });
      // Follow same-host links one level from HTML pages; never logout.
      if (res.status === 200 && /html/i.test(res.contentType || "text/html") && extractLinks) {
        // Count logout links in raw HTML (link extractor already
        // drops denylisted paths, so they never reach the queue).
        for (const m of String(res.body || "").matchAll(/href\s*=\s*["']([^"']+)["']/gi)) {
          try { if (isLogoutUrl(new URL(m[1], res.url || url).toString())) logoutLinksSkipped++; }
          catch { /* ignore */ }
        }
        const { urls } = extractLinks(res.body, res.url || url, host);
        for (const u of urls) {
          if (isLogoutUrl(u)) { logoutLinksSkipped++; continue; }
          if (isCrawlable && !isCrawlable(u, host)) continue;
          if (!visited.has(u.replace(/\/$/, ""))) queue.push(u);
        }
      }
      // Follow a non-login redirect once (recorded above as route).
      if ([301, 302, 303].includes(res.status) && location) {
        const next = new URL(location, url).toString();
        if (!isLogoutUrl(next) && !isLoginUrl(next) &&
            (!isCrawlable || isCrawlable(next, host)) &&
            !visited.has(next.replace(/\/$/, ""))) queue.unshift(next);
      }
    }
    profiles.push({
      identity: identity.label,
      sessionSource: identity.jar ? "auth-flow cookie jar"
        : Object.keys(identity.headers || {}).length ? "supplied headers" : "none",
      routes,
      authenticatedRoutes: routes.filter((r) => r.authenticated).map((r) => r.path),
      sessionExpired, expiryReason, logoutLinksSkipped,
      truncated: queue.length > 0,
    });
    coverage.push(`Auth crawl (${identity.label}): ${routes.length} route(s) visited ` +
      `(cap ${maxPagesPerIdentity}/identity), ${profiles.at(-1).authenticatedRoutes.length} authenticated 200(s)` +
      `${logoutLinksSkipped ? `, ${logoutLinksSkipped} logout link(s) never followed` : ""}` +
      `${sessionExpired ? `; SESSION EXPIRED mid-crawl (${expiryReason}) — later routes are unauthenticated evidence` : ""}.`);
  }
  const unauthPaths = new Set((profiles.find((p) => p.identity === "unauth")?.routes || [])
    .filter((r) => r.status === 200).map((r) => r.path));
  const authPaths = new Set(profiles.filter((p) => p.identity !== "unauth")
    .flatMap((p) => p.authenticatedRoutes));
  const onlyAuthenticated = [...authPaths].filter((p) => !unauthPaths.has(p)).sort();
  const onlyUnauthenticated = [...unauthPaths].filter((p) => !authPaths.has(p)).sort();
  return {
    profiles, onlyAuthenticated, onlyUnauthenticated,
    sessionExpired: profiles.filter((p) => p.sessionExpired).map((p) => p.identity),
    coverage,
    outcome: profiles.some((p) => p.routes.length) ? "clean" : "inconclusive",
  };
}

// endpoints: [{ url, owner: 'A'|'B'|null, source }]
export async function runAuthzMatrix({
  request, endpoints = [], identities = {},
} = {}) {
  const findings = [], negatives = [], coverage = [], rows = [];
  const labels = ["unauth", "A", "B"];
  for (const ep of endpoints.slice(0, MAX_AUTHZ_ENDPOINTS)) {
    const cells = {};
    const bodies = {};
    for (const label of labels) {
      const idn = identities[label] || {};
      const headers = idn.jar ? idn.jar.authHeadersFor(ep.url) : { ...(idn.headers || {}) };
      const res = await request(ep.url, { headers, followRedirects: false,
        replayCheck: "authzMatrix", replayIdentity: label });
      if (!res) { cells[label] = { status: 0, outcome: "budget-or-stopped" }; continue; }
      if (idn.jar && !res.denied && !res.error)
        idn.jar.absorb(getSetCookies(res.headers), res.url || ep.url);
      cells[label] = res.denied ? { status: 0, outcome: "scope-denied" }
        : res.error ? { status: 0, outcome: "transport-error" }
        : summarizeResponse(res);
      bodies[label] = res.denied || res.error ? "" : String(res.body || "");
    }
    const owner = ep.owner && labels.includes(ep.owner) ? ep.owner : null;
    const ownerOk = owner && cells[owner]?.status === 200;
    const likeOwner = (label) => ownerOk && cells[label]?.status === 200 &&
      (cells[label].sha256 === cells[owner].sha256 ||
        bodySimilarity(bodies[label], bodies[owner]) >= 0.85);
    const verdicts = [];
    const cross = owner === "A" ? "B" : owner === "B" ? "A" : null;
    if (cross && likeOwner(cross)) verdicts.push("horizontal-probable");
    if (likeOwner("unauth")) verdicts.push("vertical-unauthenticated");
    if (!owner && ADMIN_RE.test(pathOf(ep.url)) &&
        (cells.A?.status === 200 || cells.B?.status === 200) &&
        cells.unauth?.status !== 200)
      verdicts.push("vertical-admin-reachable");
    if (!verdicts.length)
      verdicts.push(ownerOk || cells.A?.status || cells.B?.status ? "clean" : "inconclusive");
    rows.push({ path: pathOf(ep.url), owner, source: ep.source || "discovered",
      cells, verdicts });
    if (verdicts.includes("horizontal-probable"))
      findings.push(finding({
        checkId: "tier2.authz.horizontal",
        title: `Authorization matrix: account ${cross} reads account ${owner}'s object at ${pathOf(ep.url)}`,
        cwe: "CWE-639", severity: "high", confidence: "probable", url: ep.url,
        evidence: `GET ${pathOf(ep.url)} as owner ${owner}: HTTP ${cells[owner].status} (${cells[owner].size} bytes, sha256 ${String(cells[owner].sha256).slice(0, 12)}…); ` +
          `as cross-account ${cross}: HTTP ${cells[cross].status} with owner-like body (hash/similarity compared in memory; content never stored); ` +
          `unauthenticated: HTTP ${cells.unauth.status}. Confirm with your two test accounts before submitting.`,
        impact: "Broken object-level authorization: any authenticated user may read other users' objects.",
        remediation: "Enforce per-object ownership/authorization server-side on every object access.",
        bountyEligibility: "eligible-if-confirmed",
      }));
    if (verdicts.includes("vertical-unauthenticated"))
      findings.push(finding({
        checkId: "tier2.authz.vertical",
        title: `Authorization matrix: unauthenticated read of auth-expected object at ${pathOf(ep.url)}`,
        cwe: "CWE-862", severity: "high", confidence: "probable", url: ep.url,
        evidence: `GET ${pathOf(ep.url)} unauthenticated returned HTTP 200 with an owner-like body ` +
          `(owner ${owner} HTTP ${cells[owner].status}; hash/similarity in memory only). ` +
          `Disregard if this object is intentionally public.`,
        impact: "Missing authentication/authorization may expose private objects to anyone.",
        remediation: "Require authentication and per-object authorization; default-deny anonymous access to object endpoints.",
        bountyEligibility: "eligible-if-confirmed",
      }));
    if (verdicts.includes("vertical-admin-reachable"))
      findings.push(finding({
        checkId: "tier2.authz.vertical",
        title: `Authorization matrix: admin-shaped endpoint reachable by test account at ${pathOf(ep.url)}`,
        cwe: "CWE-862", severity: "medium", confidence: "candidate", url: ep.url,
        evidence: `GET ${pathOf(ep.url)} returned HTTP 200 for a non-admin test account ` +
          `(A ${cells.A.status}, B ${cells.B.status}) while unauthenticated got HTTP ${cells.unauth.status}. ` +
          `Reachability only — whether privileged data/actions are exposed needs manual confirmation with your accounts.`,
        impact: "Possible missing function-level authorization on administrative surface.",
        remediation: "Enforce role checks server-side on admin functions; hide is not a control.",
        bountyEligibility: "eligible-if-confirmed",
      }));
    if (verdicts.includes("clean"))
      negatives.push(`Authorization matrix ${pathOf(ep.url)}: unauth ${cells.unauth.status} / A ${cells.A.status} / B ${cells.B.status} — no cross-account or unauthenticated owner-like read.`);
  }
  coverage.push(`Authorization matrix: ${rows.length} endpoint(s) x unauth/A/B GET ` +
    `(cap ${MAX_AUTHZ_ENDPOINTS} endpoints); bodies hash/similarity-compared in memory only. ` +
    `Horizontal = cross-account owner-like read; vertical = unauthenticated owner-like read or admin-shaped reachability.`);
  return { rows, findings, negatives, coverage,
    outcome: findings.length ? "finding"
      : rows.some((r) => r.verdicts.includes("inconclusive")) && !rows.some((r) => r.verdicts.includes("clean"))
        ? "inconclusive" : "clean" };
}

// Discovered object endpoints: numeric/uuid id segment in crawl/seed URLs.
export function discoverObjectEndpoints(urls = [], cap = MAX_AUTHZ_ENDPOINTS) {
  const out = [], seen = new Set();
  for (const u of urls) {
    let parsed; try { parsed = new URL(u); } catch { continue; }
    if (isLogoutUrl(u)) continue;
    const segments = parsed.pathname.split("/").filter(Boolean);
    const hasId = segments.some((s) => /^\d+$/.test(s) ||
      /^[a-f0-9]{8}-[a-f0-9-]{27,}$/i.test(s));
    const key = parsed.pathname;
    if (!hasId || seen.has(key)) continue;
    seen.add(key);
    out.push({ url: parsed.toString(), owner: null, source: "discovered-object" });
    if (out.length >= cap) break;
  }
  return out;
}
