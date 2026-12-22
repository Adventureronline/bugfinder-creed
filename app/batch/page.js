"use client";
import { useState } from "react";

// Phase 3C batch dashboard. The API key lives only in page state
// (never localStorage) and is sent as a Bearer header to /api/batch.
const MAX_URLS = 20;

export default function BatchPage() {
  const [apiKey, setApiKey] = useState("");
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [result, setResult] = useState(null);

  const urls = text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);

  async function run(e) {
    e.preventDefault(); setBusy(true); setErr(""); setResult(null);
    if (!apiKey.trim()) { setErr("Paste an API key first — create one at /developers."); setBusy(false); return; }
    if (!urls.length) { setErr("Add at least one URL (one per line)."); setBusy(false); return; }
    if (urls.length > MAX_URLS) { setErr(`Batch is capped at ${MAX_URLS} URLs (got ${urls.length}). Split the list.`); setBusy(false); return; }
    try {
      const normalized = urls.map((u) => /^https?:\/\//i.test(u) ? u : `https://${u}`);
      const r = await fetch("/api/batch", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${apiKey.trim()}` },
        body: JSON.stringify({ urls: normalized }),
        signal: AbortSignal.timeout(300_000),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || `Batch failed (HTTP ${r.status}).`);
      setResult(data);
    } catch (e2) {
      setErr(e2.name === "TimeoutError" ? "Batch timed out — scans run sequentially; try fewer URLs." : e2.message);
    } finally { setBusy(false); }
  }

  return (<div>
    <p className="badge conf-confirmed">Phase 3C · batch mode</p>
    <h1>Batch scan</h1>
    <p className="lede">Tier 1 passive scans of up to {MAX_URLS} URLs, run sequentially under the same per-scan budget. One API-key quota unit per scanned URL; partial failures are listed per URL. Need a key? <a href="/developers">Create one</a> — it is shown once and only its hash is stored. Your key stays in this page&apos;s memory only.</p>
    <form onSubmit={run}>
      <div className="scanbox">
        <input type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)}
          placeholder="bfc_live_…" aria-label="API key" autoComplete="off" />
      </div>
      <textarea value={text} onChange={(e) => setText(e.target.value)} rows={8}
        placeholder={"https://example.com\nhttps://example.org"}
        aria-label="URLs to scan, one per line"
        style={{ width: "100%", marginTop: 12 }} />
      <p className="muted small">{urls.length} URL(s){urls.length > MAX_URLS ? ` — over the ${MAX_URLS} cap` : ""}. Sequential scans can take a while; leave this tab open.</p>
      <button disabled={busy}>{busy ? "Scanning sequentially…" : "Run batch scan"}</button>
    </form>
    {err && <div className="err" role="alert">{err}</div>}
    {result && <div className="card">
      <h3>Results — {result.succeeded}/{result.total} scanned{result.failed ? `, ${result.failed} failed` : ""}</h3>
      <table><thead><tr>
        <th>URL</th><th>Status</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Info</th><th>Report</th>
      </tr></thead><tbody>
        {result.results.map((r, i) => (
          <tr key={i}>
            <td className="mono" style={{ wordBreak: "break-all" }}>{r.url}</td>
            <td>{r.ok ? "✅ scanned" : `❌ ${r.error}`}</td>
            <td>{r.ok ? r.counts.critical : "—"}</td>
            <td>{r.ok ? r.counts.high : "—"}</td>
            <td>{r.ok ? r.counts.medium : "—"}</td>
            <td>{r.ok ? r.counts.low : "—"}</td>
            <td>{r.ok ? r.counts.info : "—"}</td>
            <td>{r.ok && r.reportPath ? <a href={r.reportPath}>open</a> : "—"}</td>
          </tr>))}
      </tbody></table>
      <p className="muted small">{result.note}</p>
    </div>}
  </div>);
}
