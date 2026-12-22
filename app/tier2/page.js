"use client";
import { useEffect, useRef, useState } from "react";
import { Tier2Report } from "../../components/Tier2Report.js";
export default function Tier2() {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [reasons, setReasons] = useState([]);
  const [report, setReport] = useState(null);
  const [planner, setPlanner] = useState("default");
  const [elapsed, setElapsed] = useState(0);
  const timer = useRef(null);
  useEffect(() => () => clearInterval(timer.current), []);
  async function run(e) {
    e.preventDefault(); setBusy(true); setErr(""); setReasons([]); setReport(null); setElapsed(0);
    const started = Date.now();
    timer.current = setInterval(() => setElapsed(Math.floor((Date.now() - started) / 1000)), 500);
    const target = /^https?:\/\//i.test(url.trim()) ? url.trim() : `https://${url.trim()}`;
    try {
      const r = await fetch("/api/tier2", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ url: target, ...(planner !== "default" ? { planner } : {}) }), signal: AbortSignal.timeout(125000),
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
    {busy && <div className="progress" role="status"><strong>Actively checking {url}</strong>
      <div className="muted small">Crawling, then canary/differential/redirect/exposed-file probes with ≥200ms spacing. Budget ≤120 requests / ≤90s — this bar is elapsed time, not a made-up percentage.</div>
      <div className="bar"><i style={{ width: `${Math.min(96, elapsed * 1.2)}%` }} /></div></div>}
    {err && <div className="err" role="alert">{err}
      {reasons.length > 0 && <ul>{reasons.map((r) => <li key={r}>{r}</li>)}</ul>}
      {reasons.length > 0 && <p>Verify ownership at <a href="/verify">/verify</a>, then retry.</p>}</div>}
    <p className="muted small">Try it on our own verified host: <span className="mono">https://bugfinder-creed.vercel.app/lab</span> — the <a href="/lab">lab fixtures</a> are deliberately vulnerable fake pages with fixed twins, so confirmed findings there are expected and labelled. Rate limit 3 runs/hour/IP, 10-minute per-host cooldown. No POST, no auth, no JavaScript execution, no exploitation, no data extraction — ever.</p>
    {report && <Tier2Report report={report} />}
  </div>);
}
