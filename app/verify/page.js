"use client";
import { useEffect, useState } from "react";

async function post(path, body) {
  const r = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || `Request failed (HTTP ${r.status}).`);
  return data;
}
function Copy({ text }) {
  const [done, setDone] = useState(false);
  return <button type="button" className="btn ghost" onClick={async () => {
    try { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1500); } catch {}
  }}>{done ? "Copied" : "Copy"}</button>;
}

export default function Verify() {
  const [host, setHost] = useState("");
  const [started, setStarted] = useState(null);
  const [check, setCheck] = useState(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [scopeUrl, setScopeUrl] = useState("");
  const [scope, setScope] = useState(null);
  const [scopeErr, setScopeErr] = useState("");
  const [resumeId, setResumeId] = useState("");
  const [resumeCheck, setResumeCheck] = useState(null);
  const [resumeErr, setResumeErr] = useState("");
  // A started verification survives reloads: id+host persist locally so
  // "Check now" can be resumed after placing the token (slice-3 UI gap).
  useEffect(() => {
    try {
      const saved = JSON.parse(localStorage.getItem("bfc-verify-pending") || "null");
      if (saved?.id) { setResumeId(saved.id); if (saved.host) setHost(saved.host); }
    } catch {}
  }, []);

  async function start(e) {
    e.preventDefault(); setBusy(true); setErr(""); setCheck(null);
    try {
      const data = await post("/api/verify/start", { host: host.trim() });
      setStarted(data); setResumeId(data.id);
      try { localStorage.setItem("bfc-verify-pending", JSON.stringify({ id: data.id, host: data.host })); } catch {}
    }
    catch (e2) { setErr(e2.message); setStarted(null); }
    finally { setBusy(false); }
  }
  async function runCheck() {
    setBusy(true); setErr("");
    try { setCheck(await post("/api/verify/check", { id: started.id })); }
    catch (e2) { setErr(e2.message); }
    finally { setBusy(false); }
  }
  async function runResumeCheck(e) {
    e.preventDefault(); setBusy(true); setResumeErr(""); setResumeCheck(null);
    try {
      const data = await post("/api/verify/check", { id: resumeId.trim() });
      setResumeCheck(data);
      if (data.status === "verified") { try { localStorage.removeItem("bfc-verify-pending"); } catch {} }
    } catch (e2) { setResumeErr(e2.message); }
    finally { setBusy(false); }
  }
  async function runScope(e) {
    e.preventDefault(); setScopeErr(""); setScope(null);
    try { setScope(await post("/api/scope/check", { url: scopeUrl.trim() })); }
    catch (e2) { setScopeErr(e2.message); }
  }

  return (<div>
    <p className="badge conf-probable">Tier 2 gate · ownership verification</p>
    <h1 style={{ fontSize: 40 }}>Verify you control a host</h1>
    <p className="lede">Tier 2 active checks (crawl, XSS canary, SQLi differential, exposed files — live at /tier2) only ever run on hosts whose control is proven here. Tier 1 passive scanning stays open to any URL.</p>
    <div className="card"><h3>What verification means — and doesn&apos;t</h3>
      <ul>
        <li>It proves you control <strong>one exact host</strong> (example.com ≠ sub.example.com ≠ www.example.com), for 30 days, revocable with the token.</li>
        <li>It is <strong>not</strong> legal authorization to test third-party services your host uses (CDNs, payment, identity providers) — those stay out of scope.</li>
        <li>Sensitive TLDs (.gov, .mil, .gov.in, .nic.in, .edu) are excluded from Tier 2 entirely, even with verification.</li>
        <li>State-changing paths (/logout, /delete, …) are denylisted even on verified hosts.</li>
        <li>The token is shown once and stored only as a hash. Keep it if you may want to revoke.</li>
      </ul></div>

    <h2>1. Get a token</h2>
    <form className="scanbox" onSubmit={start}>
      <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="example.com" aria-label="Host to verify" required />
      <button disabled={busy}>{busy ? "Working…" : "Start verification"}</button>
    </form>
    {err && <div className="err" role="alert">{err}</div>}
    {started && <div className="card">
      <h3>Token for {started.host}</h3>
      <p className="muted small">Verification id <span className="mono">{started.id}</span> · place the token within 24h (by {started.expiresAt}). Use either method:</p>
      <h3>Method A — DNS TXT record</h3>
      <p className="muted">Add a TXT record named <span className="mono">{started.instructions.dnsTxt.recordName}</span> with value:</p>
      <div className="evidence">{started.instructions.dnsTxt.recordValue}</div>
      <p><Copy text={started.instructions.dnsTxt.recordValue} /></p>
      <h3>Method B — well-known file</h3>
      <p className="muted">Serve a plain-text file at <span className="mono">{started.instructions.wellKnownFile.url}</span> containing:</p>
      <div className="evidence">{started.instructions.wellKnownFile.fileContents}</div>
      <p><Copy text={started.instructions.wellKnownFile.fileContents} /></p>
      <h2>2. Check</h2>
      <button disabled={busy} onClick={runCheck}>{busy ? "Checking…" : "Check now"}</button>
      {check && <div style={{ marginTop: 14 }}>
        {check.status === "verified"
          ? <p className="ok"><strong>Verified.</strong> {typeof check.detail === "string" ? check.detail : ""} Expires {check.expiresAt}.</p>
          : <div><p><strong>Status: {check.status}.</strong> Not found yet:</p>
            <ul>
              {check.detail?.dnsTxt && <li>DNS TXT — {check.detail.dnsTxt}</li>}
              {check.detail?.wellKnownFile && <li>Well-known file — {check.detail.wellKnownFile}</li>}
              {typeof check.detail === "string" && <li>{check.detail}</li>}
            </ul></div>}
      </div>}
    </div>}

    <h2>Resume a pending verification</h2>
    <p className="muted">Started earlier (or on another visit)? Paste the verification id and check again — the token is read from your DNS TXT / well-known file, never re-entered here.</p>
    <form className="scanbox" onSubmit={runResumeCheck}>
      <input value={resumeId} onChange={(e) => setResumeId(e.target.value)} placeholder="verification id (24 hex chars)" aria-label="Verification id to resume" required />
      <button disabled={busy}>{busy ? "Checking…" : "Check by id"}</button>
    </form>
    {resumeErr && <div className="err" role="alert">{resumeErr}</div>}
    {resumeCheck && <div className="card">
      {resumeCheck.status === "verified"
        ? <p className="ok"><strong>Verified:</strong> {resumeCheck.host} · expires {resumeCheck.expiresAt}. Tier 2 is unlocked for this exact host at <a href="/tier2">/tier2</a>.</p>
        : <div><p><strong>Status: {resumeCheck.status}</strong>{resumeCheck.host ? <> for {resumeCheck.host}</> : null}.</p>
          <ul>
            {resumeCheck.detail?.dnsTxt && <li>DNS TXT — {resumeCheck.detail.dnsTxt}</li>}
            {resumeCheck.detail?.wellKnownFile && <li>Well-known file — {resumeCheck.detail.wellKnownFile}</li>}
            {typeof resumeCheck.detail === "string" && <li>{resumeCheck.detail}</li>}
          </ul></div>}
    </div>}

    <h2>Scope check</h2>
    <p className="muted">The exact gate Tier 2 will call before any active check. Paste a URL to see the decision and its reasons.</p>
    <form className="scanbox" onSubmit={runScope}>
      <input value={scopeUrl} onChange={(e) => setScopeUrl(e.target.value)} placeholder="https://example.com/some/path" aria-label="URL to scope-check" required />
      <button>Check scope</button>
    </form>
    {scopeErr && <div className="err" role="alert">{scopeErr}</div>}
    {scope && <div className="card">
      <p>{scope.allowed
        ? <span className="badge conf-confirmed">allowed</span>
        : <span className="badge sev-high">denied</span>}
        <span className="mono">{scope.host}{scope.path}</span></p>
      <ul>{scope.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
    </div>}
  </div>);
}
