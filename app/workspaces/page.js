"use client";
import { useCallback, useEffect, useState } from "react";

// Phase 4C team workspaces UI. No accounts: a workspace token (owner /
// member / viewer) is the credential, shown once when minted and kept
// only in this browser's localStorage; the server stores just its
// hash. Invites are tokens the owner shares themselves — no email.
const STORE_KEY = "bfc-workspaces";
const inputStyle = {
  background: "#0d1220", border: "1px solid var(--line)", borderRadius: 10,
  color: "var(--text)", padding: "11px 13px", fontFamily: "var(--mono)",
};

function loadLocal() {
  try { return JSON.parse(localStorage.getItem(STORE_KEY) || "[]"); } catch { return []; }
}
function saveLocal(list) {
  try { localStorage.setItem(STORE_KEY, JSON.stringify(list)); } catch { /* storage full */ }
}

// Accept a report link or a bare id; infer the kind from the path.
function parseItemRef(raw, fallbackKind) {
  const text = String(raw || "").trim();
  const scan = text.match(/\/scan\/([a-f0-9]{8,64})/i);
  if (scan) return { kind: "scan", refId: scan[1].toLowerCase() };
  const tier2 = text.match(/\/tier2\/([a-f0-9]{8,64})/i);
  if (tier2) return { kind: "tier2", refId: tier2[1].toLowerCase() };
  const bare = text.match(/^[a-f0-9]{8,64}$/i);
  if (bare) return { kind: fallbackKind, refId: text.toLowerCase() };
  return null;
}

function RoleBadge({ role }) {
  const cls = role === "owner" ? "conf-confirmed" : role === "member" ? "conf-probable" : "conf-informational";
  return <span className={`badge ${cls}`}>{role}</span>;
}

function summaryLine(item) {
  const s = item.summary;
  if (!s?.available) return s?.title || "Report unavailable";
  if (s.kind === "monitor") {
    const c = s.lastDiffCounts;
    return `${s.host} · every ${s.cadenceHours}h${s.active ? "" : " · inactive"}` +
      (c ? ` · last diff: ${c.new} new / ${c.fixed} no-longer-observed / ${c.stillOpen} still open` : " · not run yet");
  }
  const c = s.findingCounts || {};
  const parts = ["critical", "high", "medium", "low", "info"]
    .filter((k) => c[k]).map((k) => `${c[k]} ${k}`);
  return `${s.host || s.refId} · ${s.totalFindings} finding(s)${parts.length ? ` (${parts.join(", ")})` : ""}`;
}

export default function WorkspacesPage() {
  const [saved, setSaved] = useState([]);
  const [activeId, setActiveId] = useState(null);
  const [dash, setDash] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [notice, setNotice] = useState(null); // one-time token display
  const [name, setName] = useState("");
  const [ownerLabel, setOwnerLabel] = useState("");
  const [openId, setOpenId] = useState("");
  const [openToken, setOpenToken] = useState("");
  const [inviteRole, setInviteRole] = useState("member");
  const [inviteLabel, setInviteLabel] = useState("");
  const [itemKind, setItemKind] = useState("scan");
  const [itemRef, setItemRef] = useState("");
  const [itemLabel, setItemLabel] = useState("");

  useEffect(() => {
    const list = loadLocal();
    setSaved(list);
    if (list[0]) setActiveId(list[0].id);
  }, []);

  const active = saved.find((x) => x.id === activeId) || null;

  const refresh = useCallback(async (entry) => {
    if (!entry) { setDash(null); return; }
    try {
      const r = await fetch(`/api/workspaces/${entry.id}`, {
        headers: { authorization: `Bearer ${entry.token}` },
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
      setDash(data); setErr("");
      // Keep the saved label/name fresh.
      const list = loadLocal().map((x) => x.id === entry.id
        ? { ...x, name: data.workspace.name, role: data.me.role } : x);
      saveLocal(list); setSaved(list);
    } catch (e) { setDash(null); setErr(e.message); }
  }, []);

  useEffect(() => { refresh(active); }, [activeId]); // eslint-disable-line react-hooks/exhaustive-deps

  function remember(entry) {
    const list = [entry, ...loadLocal().filter((x) => x.id !== entry.id)];
    saveLocal(list); setSaved(list); setActiveId(entry.id);
  }

  async function create(e) {
    e.preventDefault(); setBusy(true); setErr(""); setNotice(null);
    try {
      const r = await fetch("/api/workspaces", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: name.trim(), ownerLabel: ownerLabel.trim() || undefined }),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || `Create failed (HTTP ${r.status}).`);
      remember({ id: data.workspace.id, name: data.workspace.name, token: data.ownerToken, role: "owner" });
      setNotice({ title: `Owner token for “${data.workspace.name}” (shown once)`, token: data.ownerToken, note: data.note });
      setName(""); setOwnerLabel("");
    } catch (e2) { setErr(e2.message); }
    finally { setBusy(false); }
  }

  async function openExisting(e) {
    e.preventDefault(); setBusy(true); setErr(""); setNotice(null);
    const entry = { id: openId.trim().toLowerCase(), token: openToken.trim() };
    try {
      const r = await fetch(`/api/workspaces/${entry.id}`, {
        headers: { authorization: `Bearer ${entry.token}` },
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || `Open failed (HTTP ${r.status}).`);
      remember({ ...entry, name: data.workspace.name, role: data.me.role });
      setDash(data); setOpenId(""); setOpenToken("");
    } catch (e2) { setErr(e2.message); }
    finally { setBusy(false); }
  }

  async function call(path, options, after) {
    if (!active) return;
    setBusy(true); setErr("");
    try {
      const r = await fetch(path, {
        ...options,
        headers: { "content-type": "application/json", authorization: `Bearer ${active.token}`, ...(options?.headers || {}) },
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || `Request failed (HTTP ${r.status}).`);
      if (after) after(data);
      await refresh(active);
      return data;
    } catch (e2) { setErr(e2.message); }
    finally { setBusy(false); }
  }

  const invite = (e) => {
    e.preventDefault(); setNotice(null);
    call(`/api/workspaces/${active.id}/members`, {
      method: "POST", body: JSON.stringify({ role: inviteRole, label: inviteLabel.trim() || undefined }),
    }, (data) => {
      setNotice({ title: `${data.member.role} token for ${data.member.label} (shown once)`, token: data.memberToken, note: data.note });
      setInviteLabel("");
    });
  };

  const addItem = (e) => {
    e.preventDefault();
    const parsed = parseItemRef(itemRef, itemKind);
    if (!parsed) { setErr("Paste a report link (/scan/<id> or /tier2/<id>) or a bare report/monitor id."); return; }
    call(`/api/workspaces/${active.id}/items`, {
      method: "POST",
      body: JSON.stringify({ ...parsed, label: itemLabel.trim() || undefined }),
    }, () => { setItemRef(""); setItemLabel(""); });
  };

  const perms = dash?.permissions || {};
  const activeOwners = (dash?.members || []).filter((m) => m.role === "owner" && !m.revoked).length;

  return (<div>
    <p className="badge conf-confirmed">Phase 4C · team workspaces</p>
    <h1 style={{ fontSize: 40 }}>Workspaces</h1>
    <p className="lede">Share scans, Tier 2 reports and monitors with a team — no accounts, no passwords. A workspace token carries a role: <strong>viewer</strong> reads, <strong>member</strong> adds/removes shared items, <strong>owner</strong> also invites and revokes. Tokens are shown once and stored only as hashes; there is no SSO and no email invite, so share tokens over a channel you trust.</p>

    {err && <div className="err" role="alert">{err}</div>}
    {notice && <div className="card">
      <h3>{notice.title}</h3>
      <div className="evidence">{notice.token}</div>
      <p className="muted small">{notice.note} Saved in this browser too.</p>
      <button className="btn ghost" onClick={() => setNotice(null)}>I saved it</button>
    </div>}

    <div className="grid">
      <form className="card" onSubmit={create}>
        <h3>Create a workspace</h3>
        <p><input value={name} onChange={(e) => setName(e.target.value)} placeholder="Workspace name (e.g. Acme security)" required style={{ ...inputStyle, width: "100%" }} /></p>
        <p><input value={ownerLabel} onChange={(e) => setOwnerLabel(e.target.value)} placeholder="Your label (optional)" style={{ ...inputStyle, width: "100%" }} /></p>
        <button disabled={busy}>{busy ? "Working…" : "Create + get owner token"}</button>
        <p className="muted small">Cap: 5 workspaces/day/IP.</p>
      </form>
      <form className="card" onSubmit={openExisting}>
        <h3>Open with a token</h3>
        <p><input value={openId} onChange={(e) => setOpenId(e.target.value)} placeholder="Workspace id" required style={{ ...inputStyle, width: "100%" }} /></p>
        <p><input value={openToken} onChange={(e) => setOpenToken(e.target.value)} placeholder="bfc_ws_… token" required style={{ ...inputStyle, width: "100%" }} /></p>
        <button disabled={busy}>{busy ? "Working…" : "Open workspace"}</button>
        <p className="muted small">The token stays in this browser; the server only ever sees its hash check.</p>
      </form>
    </div>

    {saved.length > 0 && <div className="tabs" role="tablist" aria-label="Your workspaces">
      {saved.map((x) => (
        <a key={x.id} href="#" role="tab" aria-selected={x.id === activeId}
          className={x.id === activeId ? "on" : ""}
          onClick={(e) => { e.preventDefault(); setActiveId(x.id); setNotice(null); }}>
          {x.name || x.id}{x.role ? ` · ${x.role}` : ""}
        </a>))}
    </div>}

    {active && dash && (<div>
      <h2>{dash.workspace.name} <RoleBadge role={dash.me.role} /></h2>
      <p className="mono muted small">workspace {dash.workspace.id} · you are {dash.me.label} ({dash.me.prefix}) · created {dash.workspace.createdAt}</p>
      <p className="muted small">
        {perms.inviteMembers
          ? "Owner: invite/revoke members, add/remove items."
          : perms.addItems
            ? "Member: run scans as usual, then attach the report link here for the team."
            : "Viewer: read-only. Ask an owner for a member token to add items."}
      </p>

      <h3>Shared items ({dash.items.length})</h3>
      {perms.addItems && <form className="card" onSubmit={addItem}>
        <p className="small">
          <label>Kind{" "}
            <select value={itemKind} onChange={(e) => setItemKind(e.target.value)} style={inputStyle}>
              <option value="scan">Tier 1 scan</option>
              <option value="tier2">Tier 2 report</option>
              <option value="monitor">Monitor</option>
            </select></label>{" "}
          <input value={itemRef} onChange={(e) => setItemRef(e.target.value)}
            placeholder="Report link or id" required style={{ ...inputStyle, width: 320 }} />{" "}
          <input value={itemLabel} onChange={(e) => setItemLabel(e.target.value)}
            placeholder="Label (optional)" style={{ ...inputStyle, width: 180 }} />
        </p>
        <button disabled={busy}>Share with workspace</button>
        <p className="muted small">Only server-persisted reports/monitors can be shared — browser-local reports have no server copy to show teammates.</p>
      </form>}
      {dash.items.length === 0
        ? <p className="muted">Nothing shared yet.</p>
        : <table><thead><tr><th>Item</th><th>Summary</th><th>Added by</th><th>When</th><th /></tr></thead>
          <tbody>{dash.items.map((item) => (
            <tr key={item.id}>
              <td><span className="badge conf-informational">{item.kind}</span>{" "}
                {item.summary?.href
                  ? <a href={item.summary.href}>{item.label || item.summary.title}</a>
                  : (item.label || item.refId)}
                <div className="mono muted small">{item.refId}</div></td>
              <td className="small">{summaryLine(item)}</td>
              <td className="small">{item.addedByLabel || "—"}</td>
              <td className="small">{item.createdAt}</td>
              <td>{perms.removeItems &&
                <button className="btn ghost" disabled={busy}
                  onClick={() => call(`/api/workspaces/${active.id}/items/${item.id}`, { method: "DELETE" })}>
                  Remove</button>}</td>
            </tr>))}</tbody></table>}

      <h3>Members ({dash.members.filter((m) => !m.revoked).length} active)</h3>
      {perms.inviteMembers && <form className="card" onSubmit={invite}>
        <p className="small">
          <label>Role{" "}
            <select value={inviteRole} onChange={(e) => setInviteRole(e.target.value)} style={inputStyle}>
              <option value="viewer">viewer (read-only)</option>
              <option value="member">member (add/remove items)</option>
              <option value="owner">owner (full control)</option>
            </select></label>{" "}
          <input value={inviteLabel} onChange={(e) => setInviteLabel(e.target.value)}
            placeholder="Label (e.g. Priya)" style={{ ...inputStyle, width: 220 }} />
        </p>
        <button disabled={busy}>Mint invite token</button>
        <p className="muted small">No email is sent — you share the token yourself. It is shown once.</p>
      </form>}
      <table><thead><tr><th>Member</th><th>Role</th><th>Token</th><th>Joined</th><th>Status</th><th /></tr></thead>
        <tbody>{dash.members.map((m) => (
          <tr key={m.id}>
            <td>{m.label || "—"}{m.id === dash.me.id ? " (you)" : ""}</td>
            <td><RoleBadge role={m.role} /></td>
            <td className="mono small">{m.prefix}</td>
            <td className="small">{m.createdAt}</td>
            <td className="small">{m.revoked ? "revoked" : "active"}</td>
            <td>{perms.revokeMembers && !m.revoked &&
              !(m.role === "owner" && activeOwners <= 1) &&
              <button className="btn ghost" disabled={busy}
                onClick={() => call(`/api/workspaces/${active.id}/members/${m.id}`, { method: "DELETE" })}>
                Revoke</button>}</td>
          </tr>))}</tbody></table>
      {perms.revokeMembers && activeOwners <= 1 &&
        <p className="muted small">The last active owner cannot be revoked — invite another owner first.</p>}

      <h3>Activity</h3>
      {dash.activity.length === 0
        ? <p className="muted">No activity yet.</p>
        : <ul>{dash.activity.map((a) => (
          <li key={a.id} className="small">
            <span className="mono muted">{a.createdAt}</span> · {a.detail || a.action}
          </li>))}</ul>}
    </div>)}
  </div>);
}
