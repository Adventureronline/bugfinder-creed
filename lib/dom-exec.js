// DOM XSS execution proof — pure logic (Phase 4A).
//
// Honesty contract: the hosted app NEVER executes target JavaScript.
// Vercel free-tier serverless cannot run a real browser reliably, so
// execution proof is runner-side only (the hunter's own machine, their
// own installed Chrome via playwright-core). Hosted Tier 1/Tier 2 keep
// static source->sink analysis and label it CANDIDATE. Nothing here
// fakes execution: a finding is "confirmed" only when a real browser
// actually ran the canary hook, "probable" only when the canary marker
// reached the DOM as an element but no execution was observed, and
// "inconclusive" otherwise (never reported as clean/safe).
import { randomBytes } from "node:crypto";
import { finding, truncate } from "./checks.js";

export const DOM_EXEC_MAX_PAGES = 5;
export const DOM_EXEC_TIMEOUT_MS = 15_000;

export function makeCanaryToken(rand = () => randomBytes(6).toString("hex")) {
  return `bfc${rand()}`;
}

// Canary payload: if an HTML sink (innerHTML etc.) inserts this, the
// <img> error handler fires and calls the hook installed by
// addInitScript. If a sink inserts it but handlers are stripped/CSP
// blocks inline handlers, the <bfc-canary> marker element still lands
// in the DOM — that is the "sink reached" (probable) signal. The
// payload does nothing else: no exfiltration, no dialog spam.
export function canaryPayload(token) {
  return `<bfc-canary data-bfc-token="${token}"></bfc-canary>` +
    `<img src="bfc-invalid" onerror="window.__bfcCanary&&window.__bfcCanary('${token}')">`;
}

// Init script installed before page scripts run. Records executions on
// window.__bfcEvents for the runner to read back after navigation.
export function canaryInitScript(token) {
  return `window.__bfcEvents=[];` +
    `window.__bfcCanary=function(t){window.__bfcEvents.push({token:String(t),at:Date.now(),href:String(location.href)});};` +
    `window.__bfcExpectedToken=${JSON.stringify(token)};`;
}

const SEARCH_PARAMS = ["q", "search", "query", "name", "input"];

// Build injection URLs from static-analysis sources. Hash sources get
// the payload in the fragment (SPA route preserved by appending);
// search sources get it in common parameter names (the static flow
// rarely names the parameter). document.referrer / postMessage /
// window.name cannot be injected via URL — they are returned as
// skipped with reasons, never silently dropped.
export function buildInjectionUrls(targetUrl, { sources = ["location.hash", "location.search"], token, maxPages = DOM_EXEC_MAX_PAGES } = {}) {
  if (!token) throw new Error("buildInjectionUrls needs a canary token");
  const payload = canaryPayload(token);
  const urls = [];
  const skipped = [];
  const base = new URL(targetUrl);
  for (const source of [...new Set(sources)]) {
    if (source === "location.hash" || source === "location.href" || source === "document.URL" || source === "document.documentURI") {
      const u = new URL(base);
      const existing = u.hash.replace(/^#/, "");
      u.hash = existing && !existing.includes(token)
        ? `${existing}${encodeURIComponent(payload)}`
        : encodeURIComponent(payload);
      urls.push({ url: u.toString(), injectionPoint: "hash", source });
    } else if (source === "location.search" || source === "URLSearchParams.get") {
      for (const param of SEARCH_PARAMS) {
        const u = new URL(base);
        u.searchParams.set(param, payload);
        urls.push({ url: u.toString(), injectionPoint: `search:${param}`, source });
      }
    } else {
      skipped.push({ source, reason: `${source} is not URL-injectable (needs a referring page, a postMessage sender, or window.name control); execution proof via URL canary cannot test it.` });
    }
  }
  // Dedupe, cap pages. Hash first (most common DOM XSS shape).
  const seen = new Set();
  const capped = urls.filter((x) => !seen.has(x.url) && seen.add(x.url)).slice(0, maxPages);
  return { urls: capped, skipped, truncated: urls.length > capped.length };
}

// Sources named by static candidate findings in a Tier 2 report, so
// the runner tests the flows static analysis actually saw. Falls back
// to hash+search when there were no candidates.
export function sourcesFromReport(report) {
  const sources = [];
  for (const f of report?.findings || []) {
    if (f.checkId !== "dom.xss.candidate") continue;
    const m = String(f.title).match(/Possible DOM XSS: (.+?) flows into/);
    if (m) sources.push(m[1]);
  }
  return sources.length ? [...new Set(sources)] : ["location.hash", "location.search"];
}

// Verdict from one page visit. events: window.__bfcEvents read back;
// markerInDom: a <bfc-canary data-bfc-token=token> element exists.
export function domExecVerdict({ token, events = [], markerInDom = false, dialogs = [] } = {}) {
  const hit = events.find((e) => e && e.token === token);
  if (hit) return { verdict: "confirmed", reason: "Canary hook executed in the page (inline event handler ran in target origin)." };
  if (markerInDom) return { verdict: "probable", reason: "Canary marker element reached the DOM through an HTML sink, but no handler execution was observed (CSP/inline-handler blocking or sanitizer stripped the handler). Sink reachability is proven; script execution is not." };
  return { verdict: "inconclusive", reason: "Neither canary execution nor marker insertion observed. This does NOT prove the flow is safe: the sink may need interaction, a different route/parameter, or auth state." };
}

export function domExecFindings(results, token) {
  const out = [];
  for (const r of results || []) {
    if (r.verdict !== "confirmed" && r.verdict !== "probable") continue;
    const confirmed = r.verdict === "confirmed";
    out.push(finding({
      checkId: confirmed ? "tier2.dom.xss.confirmed" : "tier2.dom.xss.probable",
      title: confirmed
        ? `DOM XSS confirmed by browser execution (${r.injectionPoint})`
        : `DOM XSS sink reached in browser, execution unproven (${r.injectionPoint})`,
      cwe: "CWE-79",
      severity: confirmed ? "high" : "medium",
      confidence: confirmed ? "confirmed" : "probable",
      url: r.url,
      evidence: `Headless Chrome (runner-side, hunter's machine) navigated to ${truncate(r.url, 160)} ` +
        `with canary token ${token} injected via ${r.injectionPoint} (static source: ${r.source || "unknown"}). ` +
        `${r.reason} Events observed: ${r.events?.length || 0}; marker in DOM: ${r.markerInDom ? "yes" : "no"}` +
        `${r.screenshot ? `; screenshot saved locally (${r.screenshot})` : ""}. ` +
        `Payload was a benign marker + hook call only; nothing was exfiltrated.`,
      impact: "Attacker-controlled URL data executes as script in a victim's session on this origin (session riding, actions as the victim, data theft from the page).",
      remediation: "Use textContent for untrusted data or sanitize with DOMPurify before HTML sinks; deploy Trusted Types + CSP without 'unsafe-inline' as defence in depth.",
      bountyEligibility: confirmed ? "potentially-eligible" : "needs-validation",
    }));
  }
  return out;
}

export const DOM_EXEC_HONESTY =
  "DOM XSS execution proof runs only in the self-hosted runner with a real browser on your machine. " +
  "The hosted app performs static source->sink analysis only and labels it candidate — it never executes target JavaScript.";
