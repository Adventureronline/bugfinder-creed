"use client";
import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
export default function Home() {
  const [url, setUrl] = useState(""); const [busy, setBusy] = useState(false); const [err, setErr] = useState(""); const [elapsed, setElapsed] = useState(0); const timer = useRef(null);
  const [recent, setRecent] = useState([]);
  useEffect(() => () => clearInterval(timer.current), []);
  useEffect(() => { try { setRecent(JSON.parse(localStorage.getItem("bfc-recent") || "[]")); } catch { setRecent([]); } }, []);
  const router = useRouter();
  async function scan(e) {
    e.preventDefault(); setBusy(true); setErr(""); setElapsed(0);
    const started = Date.now();
    timer.current = setInterval(() => setElapsed(Math.floor((Date.now() - started) / 1000)), 500);
    const target = /^https?:\/\//i.test(url.trim()) ? url.trim() : `https://${url.trim()}`;
    try {
      const r = await fetch("/api/scan", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: target }), signal: AbortSignal.timeout(45000) });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || `Scan failed (HTTP ${r.status}). Try again in a moment.`);
      try {
        localStorage.setItem(`bfc-scan-${data.id}`, JSON.stringify(data));
        const idx = JSON.parse(localStorage.getItem("bfc-recent") || "[]").filter((x) => x.id !== data.id);
        idx.unshift({ id: data.id, host: data.target?.host || target, startedAt: data.startedAt, persisted: !!data.persisted });
        localStorage.setItem("bfc-recent", JSON.stringify(idx.slice(0, 10)));
      } catch { /* storage full — persisted reports still open via their link */ }
      router.push(`/scan/${data.id}`);
    } catch (e2) {
      setErr(e2.name === "TimeoutError" ? "Scan timed out after 45s — the target may be very slow. Try again." : e2.message);
      setBusy(false);
    } finally { clearInterval(timer.current); }
  }
  return (<div>
    <p className="badge conf-confirmed">Tier 1 · passive · live</p>
    <h1>Paste a URL. Get <span className="red">evidence</span>, not a demo score.</h1>
    <p className="lede">BugFinder Creed runs a bounded passive assessment of any public URL — transport, headers, cookies, CORS, DNS posture, certificate, technology fingerprint and known-vulnerable library versions — and reports every finding with its evidence, a code-derived confidence class, coverage gaps and the checks that came back clean.</p>
    <form className="scanbox" onSubmit={scan}>
      <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com" aria-label="URL to assess" required />
      <button disabled={busy}>{busy ? `Scanning… ${elapsed}s` : "Run passive scan"}</button>
    </form>
    {busy && <div className="progress" role="status"><strong>Assessing {url}</strong><div className="muted small">Fetching the page, then checking transport, headers, cookies, CORS, DNS, certificate and known-vulnerable libraries. Usually 5–30s depending on the target — this bar is elapsed time, not a made-up percentage.</div><div className="bar"><i style={{ width: `${Math.min(96, elapsed * 3)}%` }} /></div></div>}
    {err && <div className="err" role="alert">{err}</div>}
    <p className="muted small">At most 20 requests to the target (page + CORS probe + security.txt + up to 5 same-host JS bundles + source-map HEAD checks), identified User-Agent, no crawling, no parameter testing, no exposed-file probing. Active checks (Tier 2) require ownership verification. When server persistence is configured, reports get a private-by-link shareable URL (anyone with the link can view) and re-scans show a diff against the previous scan of the same host; otherwise reports stay in your browser only.</p>
    {recent.length > 0 && <div className="card"><h3>Recent scans from this browser</h3>
      <ul>{recent.map((x) => <li key={x.id}><a href={`/scan/${x.id}`}>{x.host}</a> <span className="muted small">· {x.startedAt}{x.persisted ? " · shareable link" : " · this browser only"}</span></li>)}</ul></div>}
    <div className="grid">
      <div className="card"><h3>Confidence, not vibes</h3><p className="muted">Confirmed / Probable / Candidate / Informational — derived by code from evidence. A version-string CVE match is a Candidate with a backport warning, never “you are vulnerable”.</p></div>
      <div className="card"><h3>Live public data</h3><p className="muted">DNS-over-HTTPS, RDAP domain age, Certificate Transparency subdomains, OSV advisories prioritised by CISA KEV + FIRST EPSS — fetched fresh at scan time, degraded honestly when a source is down.</p></div>
      <div className="card"><h3>Coverage &amp; negatives</h3><p className="muted">Every report lists what could not be checked and every check that ran clean. No made-up security grade. Missing-header hygiene is tagged “usually out of scope” for bounty programs.</p></div>
    </div>
    <div className="card"><h3>Monitor + print (Phase 2C)</h3><p className="muted">Create a <a href="/monitor">monitor</a> to re-scan a site daily and see new / no-longer-observed findings (optional redacted webhook alert). Every finding carries a CVSS v3.1 score with its vector and rationale, and reports have a printable A4 view (Print / Save PDF) with evidence and citations.</p></div>
    <div className="card"><h3>Developers (Phase 3C)</h3><p className="muted">API keys + v1 API (<a href="/developers">/developers</a>, OpenAPI spec included), <a href="/batch">batch mode</a> for up to 20 URLs, a GitHub Action that fails CI at a severity threshold, and a CLI. Keys are shown once, hash-stored, quota-metered — and never widen Tier 2 scope.</p></div>
    <div className="card"><h3>Team workspaces (Phase 4C)</h3><p className="muted">Share scans, Tier 2 reports and monitors with a team at <a href="/workspaces">/workspaces</a> — no accounts or passwords. Role tokens (viewer read-only, member adds items, owner invites/revokes) are shown once and hash-stored, with an activity log. Honest limits: token auth, not SSO; invites are tokens you share yourself, no email.</p></div>
    <h2>The three tiers</h2>
    <div className="grid">
      <div className="card"><h3>Tier 1 — any URL (live)</h3><p className="muted">Single fetch + redirects, header/cookie/CSP/CORS analysis, TLS, DNS SPF/DMARC/CAA/DKIM, RDAP, CT subdomains with DNS-only takeover candidates, WAF/CDN fingerprint, JS bundle deep-dive (endpoints/routes/source maps), GraphQL fingerprint, JS library versions, masked secret patterns, security.txt. Plus a client-side <a href="/jwt">JWT analyzer</a> — tokens never leave your browser.</p></div>
      <div className="card"><h3>Tier 2 — verified owners (live)</h3><p className="muted">Ownership verification at <a href="/verify">/verify</a>, then active checks at <a href="/tier2">/tier2</a>: bounded crawl, reflected-XSS canary, SQLi differential, open-redirect proof, exposed-file checks, plus Phase 2B advanced options (HAR/OpenAPI seeds, two-account IDOR differential, GraphQL introspection, CORS deep-probe, opt-in rate-limit probe; credentials memory-only) — hard request/time budgets, every request re-checked against the deny-by-default scope gate. For bug-bounty programs, the self-hosted runner (slice 8, in the repo) runs the same engine from your own machine under a program scope file — automation/attestation gates, dry-run by default, optional curated Nuclei candidates. The hosted app never scans third-party bounty targets.</p></div>
      <div className="card"><h3>Tier 3 — never</h3><p className="muted">Brute force, DoS, RCE exploitation, database dumping, account bypass. Absent from the codebase, not hidden behind a flag.</p></div>
    </div>
  </div>);
}
