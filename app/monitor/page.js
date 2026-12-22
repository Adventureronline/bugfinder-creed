"use client";
import { useEffect, useState } from "react";

// Phase 2C monitoring UI; Phase 6C adds subdomain snapshots + alert history. Monitors created in this browser are listed
// from localStorage (id + manage token). The token is shown once at
// creation and kept only here; the server stores just its hash.
const STORE_KEY = "bfc-monitors";

function loadLocal() {
  try { return JSON.parse(localStorage.getItem(STORE_KEY) || "[]"); } catch { return []; }
}
function saveLocal(list) {
  try { localStorage.setItem(STORE_KEY, JSON.stringify(list)); } catch { /* storage full */ }
}

export default function MonitorPage() {
  const [url, setUrl] = useState("");
  const [cadence, setCadence] = useState(24);
  const [webhook, setWebhook] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [created, setCreated] = useState(null);
  const [mine, setMine] = useState([]);
  const [statuses, setStatuses] = useState({});
  const [runResults, setRunResults] = useState({});

  useEffect(() => { setMine(loadLocal()); }, []);

  async function refresh(entry) {
    try {
      const r = await fetch(`/api/monitor/${entry.id}`);
      const data = await r.json().catch(() => ({}));
      if (r.ok) setStatuses((s) => ({ ...s, [entry.id]: data }));
      else setStatuses((s) => ({ ...s, [entry.id]: { error: data.error || `HTTP ${r.status}` } }));
    } catch { setStatuses((s) => ({ ...s, [entry.id]: { error: "Network error." } })); }
  }
  useEffect(() => { mine.forEach(refresh); }, [mine]);

  async function create(e) {
    e.preventDefault(); setBusy(true); setErr(""); setCreated(null);
    try {
      const r = await fetch("/api/monitor", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({
          url: /^https?:\/\//i.test(url.trim()) ? url.trim() : `https://${url.trim()}`,
          cadenceHours: Number(cadence),
          webhookUrl: webhook.trim() || undefined,
        }),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || `Create failed (HTTP ${r.status}).`);
      const entry = { id: data.id, host: data.host, url: data.url, token: data.manageToken };
      const list = [entry, ...loadLocal().filter((x) => x.id !== entry.id)];
      saveLocal(list); setMine(list); setCreated(data);
    } catch (e2) { setErr(e2.message); }
    finally { setBusy(false); }
  }

  async function runNow(entry) {
    setRunResults((s) => ({ ...s, [entry.id]: { busy: true } }));
    try {
      const r = await fetch(`/api/monitor/${entry.id}/run`, {
        method: "POST", headers: { authorization: `Bearer ${entry.token}` },
        signal: AbortSignal.timeout(120000),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || `Run failed (HTTP ${r.status}).`);
      setRunResults((s) => ({ ...s, [entry.id]: { data } }));
      refresh(entry);
    } catch (e2) { setRunResults((s) => ({ ...s, [entry.id]: { error: e2.message } })); }
  }

  async function remove(entry) {
    try {
      const r = await fetch(`/api/monitor/${entry.id}`, {
        method: "DELETE", headers: { authorization: `Bearer ${entry.token}` },
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || `Delete failed (HTTP ${r.status}).`);
      const list = loadLocal().filter((x) => x.id !== entry.id);
      saveLocal(list); setMine(list);
    } catch (e2) { setRunResults((s) => ({ ...s, [entry.id]: { error: e2.message } })); }
  }

  return (<div>
    <p className="badge conf-confirmed">Phase 6C · subdomain monitoring + diff alerts v2</p>
    <h1 style={{ fontSize: 40 }}>Monitor a site</h1>
    <p className="lede">Re-run the passive Tier 1 scan on a cadence (daily at most) and see what changed: new findings, no-longer-observed findings, still-open count — plus a Certificate-Transparency subdomain snapshot with DNS-only status (no HTTP to discovered hosts) and diff alerts for new/disappeared subdomains, newly dangling CNAMEs, new medium+ findings, and certificates expiring within 14 days. Optional webhook gets the redacted alerts-v2 summary — never the report or evidence. CT lists can be partial, so a “disappeared” name can be a sampling gap, not proof of deletion.</p>

    <form className="card" onSubmit={create}>
      <h3>Create a monitor</h3>
      <p><input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com" aria-label="URL to monitor" required
        style={{ width: "100%", background: "#0d1220", border: "1px solid var(--line)", borderRadius: 10, color: "var(--text)", padding: "13px 15px", fontFamily: "var(--mono)" }} /></p>
      <p className="small">
        <label>Cadence (hours, min 24){" "}
          <input type="number" min="24" max="720" step="24" value={cadence}
            onChange={(e) => setCadence(e.target.value)} style={{ width: 90 }} /></label>{" "}
        <label>Webhook URL (optional, https){" "}
          <input value={webhook} onChange={(e) => setWebhook(e.target.value)} placeholder="https://hooks.example.com/…"
            style={{ width: 280 }} /></label>
      </p>
      <button disabled={busy}>{busy ? "Creating…" : "Create monitor"}</button>
      <p className="muted small">Cap: 5 monitors/day/IP. Scheduled runs need the operator cron secret configured on the deployment; manual “Run now” works regardless, once per cadence.</p>
      {err && <div className="err" role="alert">{err}</div>}
      {created && <div className="card">
        <h3>Monitor created for {created.host}</h3>
        <p className="small">Manage token (shown once — saved in this browser, copy it somewhere safe too):</p>
        <div className="evidence">{created.manageToken}</div>
        <p className="muted small">{created.note}</p>
      </div>}
    </form>

    <h2>Your monitors (this browser)</h2>
    {mine.length === 0 && <p className="muted">None yet. Monitors you create here are remembered in this browser with their manage tokens.</p>}
    {mine.map((entry) => {
      const st = statuses[entry.id];
      const run = runResults[entry.id];
      return (<div className="card" key={entry.id}>
        <h3>{entry.host}</h3>
        <p className="mono muted small">{entry.url} · monitor {entry.id}</p>
        {st?.error && <p className="err">{st.error}</p>}
        {st && !st.error && <div className="small">
          <p>Cadence {st.cadenceHours}h · {st.active ? "active" : "inactive"}
            {st.webhookConfigured ? " · webhook configured" : ""}
            {st.lastRunAt ? <> · last run {st.lastRunAt}</> : " · never run"}
            {st.nextRunAt ? <> · next allowed {st.nextRunAt}</> : ""}</p>
          {st.lastDiff && <p><strong>Last diff:</strong> {st.lastDiff.counts.new} new · {st.lastDiff.counts.fixed} no longer observed · {st.lastDiff.counts.stillOpen} still open · {st.lastDiff.counts.changed} changed
            {st.lastScanId && <> · <a href={`/scan/${st.lastScanId}`}>view report</a></>}</p>}
          {st.lastDiff?.note && <p className="muted">{st.lastDiff.note}</p>}
          {st.subdomainSnapshot && <div>
            <h4>Subdomain snapshot ({st.subdomainSnapshot.counts?.total ?? st.subdomainSnapshot.names?.length ?? 0} CT names
              {st.subdomainSnapshot.source ? <> via {st.subdomainSnapshot.source}</> : ""}
              {st.subdomainSnapshot.partial ? " · partial CT list" : ""}
              {" "}· DNS checked {st.subdomainSnapshot.dnsChecked}/{st.subdomainSnapshot.counts?.total ?? 0})</h4>
            {st.subdomainSnapshot.names?.length > 0
              ? <table className="small"><thead><tr><th>Subdomain</th><th>DNS status</th><th>CNAME / service</th><th>Takeover candidate</th></tr></thead>
                  <tbody>{st.subdomainSnapshot.names.map((n) => (
                    <tr key={n.name}><td className="mono">{n.name}</td><td>{n.dnsStatus}</td>
                      <td className="mono">{n.cname ? `${n.cname}${n.service ? ` (${n.service})` : ""}` : "—"}</td>
                      <td>{n.takeoverCandidate ? "⚠ dangling — verify manually" : "—"}</td></tr>))}
                  </tbody></table>
              : <p className="muted">No CT subdomains discovered in the last run.</p>}
            <p className="muted">{st.subdomainSnapshot.note}</p>
          </div>}
          {st.alertHistory?.length > 0 && <div>
            <h4>Alert history ({st.alertHistory.length})</h4>
            <ul className="small">{[...st.alertHistory].reverse().map((a, i) => (
              <li key={i}><span className="mono">{a.at}</span> · <strong>{a.type}</strong> ({a.severity}) — {a.title}
                {a.detail ? <span className="muted"> {a.detail}</span> : null}</li>))}
            </ul>
          </div>}
        </div>}
        {run?.busy && <p className="muted small">Running Tier 1 scan…</p>}
        {run?.error && <p className="err">{run.error}</p>}
        {run?.data && <p className="small"><strong>Run done:</strong> {run.data.firstRun ? "first run, baseline recorded" :
          `${run.data.counts.new} new · ${run.data.counts.fixed} no longer observed · ${run.data.counts.stillOpen} still open`}
          {" "}· <a href={`/scan/${run.data.scanId}`}>view report</a>
          {run.data.webhook ? (run.data.webhook.delivered ? " · webhook delivered" : " · webhook delivery failed") : ""}
          {run.data.alerts?.length ? <> · {run.data.alerts.length} alert(s): {run.data.alerts.map((a) => a.type).join(", ")}</> : " · no alerts"}</p>}
        <p>
          <button className="btn ghost" onClick={() => runNow(entry)} disabled={run?.busy}>Run now</button>{" "}
          <button className="btn ghost" onClick={() => refresh(entry)}>Refresh status</button>{" "}
          <button className="btn ghost" onClick={() => remove(entry)}>Delete</button>
        </p>
      </div>);
    })}
  </div>);
}
