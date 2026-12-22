"use client";
import { useState } from "react";

// Phase 3C self-serve API key creation. The key is shown once by the
// server (hash stored); this component keeps it only in page state
// unless the visitor copies it — nothing is persisted client-side.
export default function ApiKeyCreator() {
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [created, setCreated] = useState(null);
  const [copied, setCopied] = useState(false);

  async function create(e) {
    e.preventDefault(); setBusy(true); setErr(""); setCreated(null); setCopied(false);
    try {
      const r = await fetch("/api/keys", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ label: label.trim() || undefined }),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || `Key creation failed (HTTP ${r.status}).`);
      setCreated(data);
    } catch (e2) { setErr(e2.message); } finally { setBusy(false); }
  }

  async function copyKey() {
    try { await navigator.clipboard.writeText(created.apiKey); setCopied(true); }
    catch { setCopied(false); }
  }

  return (<div>
    <form className="scanbox" onSubmit={create}>
      <input value={label} onChange={(e) => setLabel(e.target.value)}
        placeholder="Label (optional, e.g. ci)" aria-label="API key label" maxLength={80} />
      <button disabled={busy}>{busy ? "Creating…" : "Create API key"}</button>
    </form>
    {err && <div className="err" role="alert">{err}</div>}
    {created && <div className="card">
      <h3>Your API key — shown once</h3>
      <p className="mono" style={{ wordBreak: "break-all" }}>{created.apiKey}</p>
      <p className="muted small">{created.note} Quota: {created.key?.ratePerDay} scans/day (UTC).
        Prefix <span className="mono">{created.key?.prefix}</span> identifies it in lists.
        Store it in a secret manager / CI secret — never commit it.</p>
      <button type="button" onClick={copyKey}>{copied ? "Copied ✓" : "Copy key"}</button>
    </div>}
  </div>);
}
