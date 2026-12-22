"use client";
import { useEffect, useRef, useState } from "react";
import { Tier2Report } from "../../components/Tier2Report.js";
import { parseHar } from "../../lib/har.js";
import { parseOpenApi } from "../../lib/openapi.js";

const fieldStyle = {
  width: "100%", background: "#0d1220", border: "1px solid var(--line)",
  borderRadius: 10, color: "var(--text)", padding: "10px 12px",
  fontFamily: "var(--mono)", fontSize: 13, margin: "4px 0 10px",
};

export default function Tier2() {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [reasons, setReasons] = useState([]);
  const [report, setReport] = useState(null);
  const [planner, setPlanner] = useState("default");
  const [elapsed, setElapsed] = useState(0);
  // Phase 2B advanced state. HAR/OpenAPI files are parsed in the
  // browser; only stripped seed URLs are sent. Auth header values are
  // sent per-request for the run and never stored by the server.
  const [seeds, setSeeds] = useState([]);
  const [seedInfo, setSeedInfo] = useState("");
  const [authA, setAuthA] = useState("");
  const [authB, setAuthB] = useState("");
  const [idorAUrl, setIdorAUrl] = useState("");
  const [idorBUrl, setIdorBUrl] = useState("");
  const [checkIdor, setCheckIdor] = useState(false);
  const [checkGraphql, setCheckGraphql] = useState(false);
  const [graphqlPath, setGraphqlPath] = useState("/graphql");
  const [checkCorsDeep, setCheckCorsDeep] = useState(false);
  const [checkRateLimit, setCheckRateLimit] = useState(false);
  const [rateLimitPath, setRateLimitPath] = useState("");
  const timer = useRef(null);
  useEffect(() => () => clearInterval(timer.current), []);

  function targetHost() {
    try { return new URL(/^https?:\/\//i.test(url.trim()) ? url.trim() : `https://${url.trim()}`).hostname; }
    catch { return null; }
  }
  async function onSeedFile(kind, file) {
    if (!file) return;
    setSeedInfo("");
    try {
      const text = await file.text();
      const host = targetHost();
      const parsed = kind === "har"
        ? parseHar(text, { host })
        : parseOpenApi(text, { host, baseUrl: url.trim() ? (/^https?:\/\//i.test(url.trim()) ? url.trim() : `https://${url.trim()}`) : null });
      if (!parsed.ok) { setSeedInfo(`${kind.toUpperCase()} import failed: ${parsed.error}`); return; }
      setSeeds((prev) => [...prev, ...parsed.seeds].slice(0, 50));
      const st = parsed.stats;
      setSeedInfo(`${kind.toUpperCase()} parsed in your browser: ${parsed.seeds.length} seed(s) kept` +
        `${st.nonGetDropped ? `, ${st.nonGetDropped} non-GET dropped` : ""}` +
        `${st.offHostDropped ? `, ${st.offHostDropped} off-host dropped` : ""}` +
        `${st.sensitiveParamsStripped ? `, ${st.sensitiveParamsStripped} credential param(s) stripped` : ""}` +
        `. Header values and POST bodies never leave this page` +
        `${parsed.headerNames.length ? ` (auth header names seen: ${parsed.headerNames.join(", ")})` : ""}.`);
    } catch (e) {
      setSeedInfo(`${kind.toUpperCase()} import failed: ${e.message}`);
    }
  }

  async function run(e) {
    e.preventDefault(); setBusy(true); setErr(""); setReasons([]); setReport(null); setElapsed(0);
    const started = Date.now();
    timer.current = setInterval(() => setElapsed(Math.floor((Date.now() - started) / 1000)), 500);
    const target = /^https?:\/\//i.test(url.trim()) ? url.trim() : `https://${url.trim()}`;
    const abs = (v) => { try { return new URL(v.trim(), target).toString(); } catch { return v.trim(); } };
    const body = {
      url: target,
      ...(planner !== "default" ? { planner } : {}),
      ...(seeds.length ? { seeds } : {}),
      ...(authA.trim() ? { authA: authA.trim() } : {}),
      ...(authB.trim() ? { authB: authB.trim() } : {}),
      checks: { idor: checkIdor, graphql: checkGraphql, corsDeep: checkCorsDeep, rateLimit: checkRateLimit },
      ...(checkIdor && idorAUrl.trim() && idorBUrl.trim()
        ? { idorObjects: [{ aUrl: abs(idorAUrl), bUrl: abs(idorBUrl) }] } : {}),
      ...(checkGraphql && graphqlPath.trim() ? { graphqlUrl: abs(graphqlPath) } : {}),
      ...(checkRateLimit && rateLimitPath.trim() ? { rateLimitUrl: abs(rateLimitPath) } : {}),
    };
    try {
      const r = await fetch("/api/tier2", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify(body), signal: AbortSignal.timeout(125000),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) { setReasons(data.reasons || []); throw new Error(data.error || `Tier 2 failed (HTTP ${r.status}).`); }
      setReport(data);
    } catch (e2) {
      setErr(e2.name === "TimeoutError" ? "Tier 2 timed out — the target may be very slow. Try again later." : e2.message);
    } finally { setBusy(false); clearInterval(timer.current); }
  }
  return (<div>
    <p className="badge conf-confirmed">Tier 2 · active · verified hosts only</p>
    <h1 style={{ fontSize: 40 }}>Active checks, behind the gate</h1>
    <p className="lede">Bounded crawl (same exact host, ≤25 pages), reflected-XSS canary, SQLi differential, open-redirect proof and exposed-file checks — GET only, ≤120 requests, every request re-checked against the scope gate. The host must be <a href="/verify">ownership-verified</a> first; unverified hosts are denied before a single request is sent.</p>
    <form className="scanbox" onSubmit={run}>
      <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://your-verified-host.example/lab" aria-label="Verified-host URL for Tier 2" required />
      <button disabled={busy}>{busy ? `Running… ${elapsed}s` : "Run Tier 2"}</button>
    </form>
    <p className="muted small"><label>Planner:{" "}
      <select value={planner} onChange={(e) => setPlanner(e.target.value)} aria-label="Tier 2 planner">
        <option value="default">Default (eval gate decides)</option>
        <option value="agent">Agent (adaptive expected-value ordering)</option>
        <option value="baseline">Baseline (fixed order)</option>
      </select></label>{" "}
      The agent planner only chooses check order and may stop early; scope gate and budgets are identical. No LLM — see <a href="/models">/models</a> for the measured comparison.</p>
    <details className="card">
      <summary style={{ cursor: "pointer" }}><strong>Advanced (Phase 2B): HAR/OpenAPI seeds, two-account IDOR, GraphQL, CORS deep, rate-limit</strong></summary>
      <p className="muted small">All advanced checks stay behind the same scope gate and budgets. Test-account auth headers are <strong>never stored</strong> — they are used in memory for this run only and appear nowhere in the report (header names only). Use your own test accounts only.</p>
      <div className="grid">
        <div>
          <label className="small">HAR file (parsed in your browser; cookies/tokens stripped)
            <input type="file" accept=".har,.json" style={fieldStyle}
              onChange={(e) => onSeedFile("har", e.target.files?.[0])} /></label>
          <label className="small">OpenAPI JSON spec (YAML not supported — convert to JSON)
            <input type="file" accept=".json" style={fieldStyle}
              onChange={(e) => onSeedFile("openapi", e.target.files?.[0])} /></label>
          {seedInfo && <p className="muted small">{seedInfo}</p>}
          {seeds.length > 0 && <p className="muted small">{seeds.length} seed(s) queued.{" "}
            <button type="button" onClick={() => { setSeeds([]); setSeedInfo(""); }}>Clear seeds</button></p>}
        </div>
        <div>
          <label className="small">Account A auth headers (one per line, e.g. <span className="mono">Cookie: session=…</span>) — never stored
            <textarea value={authA} onChange={(e) => setAuthA(e.target.value)} rows={2}
              style={fieldStyle} autoComplete="off" spellCheck={false} placeholder={"x-lab-user: alice"} /></label>
          <label className="small">Account B auth headers — never stored
            <textarea value={authB} onChange={(e) => setAuthB(e.target.value)} rows={2}
              style={fieldStyle} autoComplete="off" spellCheck={false} placeholder={"x-lab-user: bob"} /></label>
        </div>
      </div>
      <p className="small"><label><input type="checkbox" checked={checkIdor} onChange={(e) => setCheckIdor(e.target.checked)} />{" "}
        <strong>IDOR differential</strong> — fetch each account&apos;s object as owner / other account / unauthenticated (6 GETs; bodies hashed, never stored)</label></p>
      {checkIdor && <div className="grid">
        <label className="small">Object URL owned by A
          <input value={idorAUrl} onChange={(e) => setIdorAUrl(e.target.value)} style={fieldStyle} placeholder="/lab/object/1" /></label>
        <label className="small">Object URL owned by B
          <input value={idorBUrl} onChange={(e) => setIdorBUrl(e.target.value)} style={fieldStyle} placeholder="/lab/object/2" /></label>
      </div>}
      <p className="small"><label><input type="checkbox" checked={checkGraphql} onChange={(e) => setCheckGraphql(e.target.checked)} />{" "}
        <strong>GraphQL introspection</strong> — one fixed read-only POST query (documented exception to GET-only)</label></p>
      {checkGraphql && <label className="small">GraphQL path
        <input value={graphqlPath} onChange={(e) => setGraphqlPath(e.target.value)} style={fieldStyle} placeholder="/graphql" /></label>}
      <p className="small"><label><input type="checkbox" checked={checkCorsDeep} onChange={(e) => setCheckCorsDeep(e.target.checked)} />{" "}
        <strong>CORS deep probe</strong> — evil / null / suffix-trick / http-downgrade Origin variants (≤4 GETs, no credentials sent)</label></p>
      <p className="small"><label><input type="checkbox" checked={checkRateLimit} onChange={(e) => setCheckRateLimit(e.target.checked)} />{" "}
        <strong>Rate-limit presence</strong> (opt-in) — up to 20 GETs to a harmless path, stops on 429/5xx</label></p>
      {checkRateLimit && <label className="small">Harmless path for rate-limit probe (default: target URL)
        <input value={rateLimitPath} onChange={(e) => setRateLimitPath(e.target.value)} style={fieldStyle} placeholder="/lab" /></label>}
    </details>
    {busy && <div className="progress" role="status"><strong>Actively checking {url}</strong>
      <div className="muted small">Crawling, then canary/differential/redirect/exposed-file probes with ≥200ms spacing. Budget ≤120 requests / ≤90s — this bar is elapsed time, not a made-up percentage.</div>
      <div className="bar"><i style={{ width: `${Math.min(96, elapsed * 1.2)}%` }} /></div></div>}
    {err && <div className="err" role="alert">{err}
      {reasons.length > 0 && <ul>{reasons.map((r) => <li key={r}>{r}</li>)}</ul>}
      {reasons.length > 0 && <p>Verify ownership at <a href="/verify">/verify</a>, then retry.</p>}</div>}
    <p className="muted small">Try it on our own verified host: <span className="mono">https://bugfinder-creed.vercel.app/lab</span> — the <a href="/lab">lab fixtures</a> are deliberately vulnerable fake pages with fixed twins, so confirmed findings there are expected and labelled. Rate limit 3 runs/hour/IP, 10-minute per-host cooldown. No POST forms, no JavaScript execution, no exploitation, no data extraction — ever. (Single exception: the opt-in fixed read-only GraphQL introspection query.)</p>
    {report && <Tier2Report report={report} />}
  </div>);
}
