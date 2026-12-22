"use client";
import { useEffect, useState } from "react";
export function useScan(id) {
  const [scan, setScan] = useState(null); const [missing, setMissing] = useState(false);
  useEffect(() => {
    try {
      const raw = localStorage.getItem(`bfc-scan-${id}`);
      if (raw) setScan(JSON.parse(raw)); else setMissing(true);
    } catch { setMissing(true); }
  }, [id]);
  return { scan, missing };
}
export function Tabs({ id, on }) {
  return (<div className="tabs">
    <a className={on === "overview" ? "on" : ""} href={`/scan/${id}`}>Overview</a>
    <a className={on === "findings" ? "on" : ""} href={`/scan/${id}/findings`}>Findings</a>
    <a className={on === "surface" ? "on" : ""} href={`/scan/${id}/surface`}>Attack surface</a>
    <a href="/">New scan</a></div>);
}
export function Missing() {
  return (<div className="card"><h2>Report not in this browser</h2>
    <p className="muted">Slice 1 stores reports only in the browser that ran the scan (no server persistence yet). Run the scan again from the home page.</p>
    <a className="btn" href="/">Run a scan</a></div>);
}
export function FindingCard({ f }) {
  return (<div className={`card finding sev-${f.severity}`}>
    <div><span className={`badge sev-${f.severity}`}>{f.severity}</span>
      <span className={`badge conf-${f.confidence}`}>{f.confidence}</span>
      <span className="badge">{f.cwe}</span>
      {f.kev && <span className="badge sev-high">CISA KEV: actively exploited</span>}
      {f.epss && <span className="badge">EPSS {(f.epss.epss * 100).toFixed(1)}%</span>}
      <span className="badge">{f.bountyEligibility === "usually-out-of-scope" ? "bounty: usually out of scope" : `bounty: ${f.bountyEligibility}`}</span></div>
    <h3>{f.id} · {f.title}</h3>
    <p className="mono muted">{f.url} · rule {f.checkId} · fingerprint {f.fingerprint}</p>
    <p><strong>Evidence</strong></p><div className="evidence">{f.evidence}</div>
    <p><strong>Impact.</strong> {f.impact}</p>
    <p><strong>Remediation.</strong> {f.remediation}</p>
    {f.references?.length > 0 && <p className="small">{f.references.map((r) => <span key={r}><a href={r} target="_blank" rel="noreferrer">{r}</a>{" "}</span>)}</p>}
  </div>);
}
// Display truncation always ends with "…" — never a silent mid-string cut.
export function truncateText(value, max = 240) {
  const s = String(value ?? "");
  return s.length > max ? `${s.slice(0, max)}…` : s;
}
export function download(name, text, type) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
export function toMarkdown(scan) {
  const lines = [`# BugFinder Creed — Tier 1 passive report`, ``,
    `- Target: ${scan.target.finalUrl}`, `- Scan: ${scan.id} · ${scan.startedAt} · ruleset ${scan.rulesetVersion}`,
    `- Requests to target: ${scan.requestsUsed}/${scan.requestBudget}`, ``, `## Coverage`, ...scan.coverage.map((c) => `- ${c}`), ``, `## Findings`];
  for (const f of scan.findings) lines.push(``, `### ${f.id} ${f.title}`, `- Severity: ${f.severity} · Confidence: ${f.confidence} · ${f.cwe} · bounty: ${f.bountyEligibility}`, `- Evidence: ${f.evidence}`, `- Impact: ${f.impact}`, `- Remediation: ${f.remediation}`);
  if (scan.profile?.tech?.length) lines.push(``, `## Technology fingerprint`, ...scan.profile.tech.map((t) => `- ${t.name} — ${t.evidence}`));
  if (scan.profile?.dns) { const d = scan.profile.dns; lines.push(``, `## DNS observed`, `- A: ${d.a.join(", ") || "—"}`, `- AAAA: ${d.aaaa.join(", ") || "—"}`, `- NS: ${d.ns.join(", ") || "—"}`, `- MX: ${d.mx.join(", ") || "—"}`, `- SPF: ${d.spf || "—"}`, `- DMARC: ${d.dmarc || "—"}`, `- CAA: ${d.caa.join("; ") || "—"}`); }
  if (scan.surface) { const sf = scan.surface; lines.push(``, `## Attack surface (observed, not probed)`, `- Subdomains (CT${sf.subdomainSource ? ` via ${sf.subdomainSource}` : ""}${sf.subdomainPartial ? ", first page / partial" : ""}): showing ${sf.subdomains.length}${sf.subdomainTotal > sf.subdomains.length ? ` of ${sf.subdomainTotal}` : ""}`, `- API-like endpoints: ${sf.endpoints.join(", ") || "none observed"}`, `- Resource hosts: ${(sf.externalHosts || []).map((h) => `${h.host} (${h.kind}×${h.count})`).join(", ") || "—"}`, `- Internal path samples (showing ${(sf.internalPaths || []).length} of ${sf.internalPathTotal ?? (sf.internalPaths || []).length}): ${(sf.internalPaths || []).join(", ") || "—"}`); }
  lines.push(``, `## Checks that ran clean`, ...scan.negatives.map((n) => `- ${n}`));
  return lines.join("\n");
}
