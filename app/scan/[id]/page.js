"use client";
import { use } from "react";
import { useScan, Tabs, Missing, download, toMarkdown, truncateText } from "../../../components/Report.js";
import { toSarif } from "../../../lib/sarif.js";
import { GroundedReport, BountyExportButtons } from "../../../components/GroundedReport.js";
export default function Overview({ params }) {
  const { id } = use(params); const { scan, missing } = useScan(id);
  if (missing) return <Missing />; if (!scan) return <p className="muted">Loading report…</p>;
  const c = scan.counts;
  return (<div>
    <h1 style={{ fontSize: 34 }}>Scan {scan.id}</h1>
    <p className="mono">{scan.target.finalUrl}</p>
    <p className="muted small">Tier {scan.tier} passive · ruleset {scan.rulesetVersion} · {scan.startedAt} · {(scan.durationMs / 1000).toFixed(1)}s · {scan.requestsUsed}/{scan.requestBudget} target requests · sources: {scan.sources.join(", ")}</p>
    <Tabs id={id} on="overview" />
    {scan.persisted
      ? <p className="muted small">Saved server-side — this link is shareable: anyone with this link can view the report, so don&apos;t share scans of sensitive targets.</p>
      : <p className="muted small">{scan.persistenceNote || "Stored only in this browser — this link will not open for anyone else."}</p>}
    {scan.diff && <div className="card"><h3>Since last recorded scan of {scan.diff.host || scan.target.host} ({scan.diff.previousStartedAt || "earlier"})</h3>
      <p><strong>{scan.diff.counts.new} new · {scan.diff.counts.fixed} no longer observed · {scan.diff.counts.stillOpen} still open · {scan.diff.counts.changed} changed</strong></p>
      {scan.diff.new.length > 0 && <><p className="small"><strong>New</strong></p><ul>{scan.diff.new.map((f) => <li key={f.fingerprint}><span className={`badge sev-${f.severity}`}>{f.severity}</span> <span className={`badge conf-${f.confidence}`}>{f.confidence}</span> {f.title}</li>)}</ul></>}
      {scan.diff.fixed.length > 0 && <><p className="small"><strong>No longer observed (&ldquo;fixed&rdquo;)</strong></p><ul>{scan.diff.fixed.map((f) => <li key={f.fingerprint}><span className="ok">✓</span> {f.title}</li>)}</ul></>}
      {scan.diff.changed.length > 0 && <><p className="small"><strong>Changed severity/confidence</strong></p><ul>{scan.diff.changed.map((f) => <li key={f.fingerprint}>{f.title} — {f.previousSeverity}/{f.previousConfidence} → {f.severity}/{f.confidence}</li>)}</ul></>}
      <p className="muted small">{scan.diff.note}</p></div>}
    {!scan.diff && scan.firstRecorded && <div className="card"><h3>Re-scan diff</h3><p className="muted">First recorded scan of {scan.target.host} — scan it again later and this card will show what is new, no longer observed, or still open.</p></div>}
    <div className="grid">
      {["critical","high","medium","low","info"].map((s) => <div className="card" key={s}><div className="stat">{c[s] || 0}</div><span className={`badge sev-${s}`}>{s}</span></div>)}
    </div>
    <div className="card"><h3>By confidence</h3>
      {["confirmed","probable","candidate","informational"].map((s) => <span key={s} className={`badge conf-${s}`}>{s}: {c[s] || 0}</span>)}
      <p className="muted small">No aggregate security score — counts, coverage and evidence only.</p>
      {scan.triage && <p className="muted small">{scan.triage} <a href="/models">Model card</a></p>}</div>
    <div className="card"><h3>Target profile</h3>
      <table><tbody>
        <tr><td>Final URL / status</td><td className="mono">{scan.target.finalUrl} · HTTP {scan.target.status}</td></tr>
        <tr><td>Redirect chain</td><td className="mono">{scan.target.redirectChain.map((r) => `${r.status} ${r.url}`).join(" → ")}</td></tr>
        <tr><td>Technology (evidence-based)</td><td>{scan.profile.tech.length ? scan.profile.tech.map((t) => `${t.name} (${t.evidence})`).join("; ") : "none fingerprinted"}</td></tr>
        <tr><td>JS libraries</td><td>{scan.profile.libraries.length ? scan.profile.libraries.map((l) => `${l.package}@${l.version}`).join(", ") : "no versioned libraries detected"}</td></tr>
        <tr><td>TLS</td><td>{scan.profile.tls ? `${scan.profile.tls.protocol || "?"} · issuer ${scan.profile.tls.issuer || "?"} · subject ${scan.profile.tls.subject || "?"} · valid ${scan.profile.tls.validFrom || "?"} → ${scan.profile.tls.validTo || "?"} (${scan.profile.tls.daysToExpiry} days) · certificate chain verified: ${(scan.profile.tls.certificateChainVerified ?? scan.profile.tls.authorized) ? "yes" : "no"}${scan.profile.tls.sans?.length ? ` · SANs (showing ${scan.profile.tls.sans.length} of ${scan.profile.tls.sanCount ?? scan.profile.tls.sans.length}, scanned-host matches first): ${scan.profile.tls.sans.join(", ")}${scan.profile.tls.sanMatchesHost === false ? " (no SAN matches the scanned host)" : ""}` : ""}` : "n/a"}</td></tr>
        <tr><td>Domain</td><td>{scan.profile.domain ? `registered ${scan.profile.domain.registered || "?"} (${scan.profile.domain.ageDays ?? "?"} days) · expires ${scan.profile.domain.expires || "?"} · registrar ${scan.profile.domain.registrar || "?"}` : "RDAP unavailable"}</td></tr>
        <tr><td>security.txt</td><td>{scan.profile.securityTxt ? (typeof scan.profile.securityTxt === "object" ? `Contact: ${scan.profile.securityTxt.contact.join(", ")}${scan.profile.securityTxt.expires ? ` · Expires: ${scan.profile.securityTxt.expires}` : ""}${scan.profile.securityTxt.policy ? ` · Policy: ${scan.profile.securityTxt.policy}` : ""}` : "present") : "not found"}</td></tr>
      </tbody></table></div>
    {scan.profile.dns && <div className="card"><h3>DNS records observed</h3>
      <table><tbody>
        {[["A", scan.profile.dns.a], ["AAAA", scan.profile.dns.aaaa], ["NS", scan.profile.dns.ns], ["MX", scan.profile.dns.mx], ["TXT", scan.profile.dns.txt], ["DMARC", scan.profile.dns.dmarcRecords], ["CAA", scan.profile.dns.caa]].map(([label, vals]) => (
          <tr key={label}><td>{label}</td><td className="mono" title={vals?.length ? vals.join(" · ") : undefined}>{vals?.length ? truncateText(vals.join(" · "), 320) : "— none returned"}</td></tr>))}
      </tbody></table>
      <p className="muted small">Via Cloudflare DNS-over-HTTPS at scan time. SPF/DMARC/CAA posture is assessed in Findings / clean checks.</p></div>}
    {scan.profile.headers?.length > 0 && <div className="card"><h3>Security-relevant response headers ({scan.profile.headers.length})</h3>
      <table><tbody>{scan.profile.headers.map((h) => <tr key={h.name}><td className="mono">{h.name}</td><td className="mono" title={h.truncated ? "Value truncated for display (…)" : undefined}>{truncateText(h.value, 240)}</td></tr>)}</tbody></table></div>}
    {scan.profile.cookies?.length > 0 && <div className="card"><h3>Cookies set ({scan.profile.cookies.length})</h3>
      <table><tbody>{scan.profile.cookies.map((c, i) => <tr key={i}><td className="mono">{c.name}</td><td className="mono">value {c.valueLength} chars (masked) · Secure: {String(c.secure)} · HttpOnly: {String(c.httpOnly)} · SameSite: {c.sameSite || "—"}{c.domain ? ` · Domain: ${c.domain}` : ""}{c.path ? ` · Path: ${c.path}` : ""}{c.maxAge ? ` · Max-Age: ${c.maxAge}` : ""}</td></tr>)}</tbody></table></div>}
    <div className="card"><h3>Coverage — what this scan did not do</h3><ul>{scan.coverage.map((x, i) => <li key={i}>{x}</li>)}</ul></div>
    <div className="card"><h3>Checks that ran clean ({scan.negatives.length})</h3>
      <ul>{scan.negatives.map((n, i) => <li key={i}><span className="ok">✓</span> {n}</li>)}</ul></div>
    <p>
      <button className="btn ghost" onClick={() => download(`bugfinder-${scan.id}.json`, JSON.stringify(scan, null, 2), "application/json")}>Download JSON</button>{" "}
      <button className="btn ghost" onClick={() => download(`bugfinder-${scan.id}.md`, toMarkdown(scan), "text/markdown")}>Download Markdown</button>{" "}
      <button className="btn ghost" onClick={() => download(`bugfinder-${scan.id}.sarif`, JSON.stringify(toSarif(scan), null, 2), "application/sarif+json")}>Download SARIF</button>{" "}
      <a className="btn ghost" href={`/scan/${id}/print`}>Print / Save PDF</a>{" "}
      <a className="btn ghost" href={`/scan/${id}/findings`}>View {scan.findings.length} findings →</a>
    </p>
    <GroundedReport report={scan} />
    <BountyExportButtons report={scan} />
  </div>);
}
