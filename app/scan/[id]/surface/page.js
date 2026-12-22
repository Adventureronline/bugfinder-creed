"use client";
import { use } from "react";
import { useScan, Tabs, Missing } from "../../../../components/Report.js";
export default function Surface({ params }) {
  const { id } = use(params); const { scan, missing } = useScan(id);
  if (missing) return <Missing />; if (!scan) return <p className="muted">Loading…</p>;
  const s = scan.surface;
  return (<div><h1 style={{ fontSize: 34 }}>Attack surface</h1><p className="mono muted">{scan.target.domain}</p>
    <Tabs id={id} on="surface" />
    <div className="card"><h3>Subdomains from Certificate Transparency (showing {s.subdomains.length}{s.subdomainTotal > s.subdomains.length ? ` of ${s.subdomainTotal}` : ""}{s.subdomainPartial ? " · first page / partial" : ""})</h3>
      <p className="muted small">{s.subdomainNote}{s.subdomainSource ? ` Source: ${s.subdomainSource}.` : ""}{s.subdomainPartial ? " Partial list — not a complete enumeration of subdomains." : ""}</p>
      {s.subdomains.length ? <p className="mono">{s.subdomains.join(" · ")}</p> : <p className="muted">None returned (source may have been unavailable — see coverage).</p>}</div>
    <div className="card"><h3>Scripts on scanned page ({s.scripts.length})</h3>
      {s.scripts.length ? <ul className="mono">{s.scripts.map((x, i) => <li key={i}>{x}</li>)}</ul> : <p className="muted">None.</p>}</div>
    <div className="card"><h3>API-like endpoints referenced in HTML ({s.endpoints.length})</h3>
      {s.endpoints.length ? <ul className="mono">{s.endpoints.map((x, i) => <li key={i}>{x}</li>)}</ul> : <p className="muted">None observed in served HTML (JS-rendered routes are not executed in Tier 1).</p>}
      <p className="muted small">Forms on page: {s.formCount}{s.formActions?.length ? ` · actions: ${s.formActions.join(", ")}` : ""}. Endpoints are observed, not probed.</p></div>
    {s.externalHosts?.length > 0 && <div className="card"><h3>Resource hosts referenced ({s.externalHosts.length})</h3>
      <table><tbody>{s.externalHosts.map((h) => <tr key={h.host + h.kind}><td className="mono">{h.host}</td><td>{h.kind} · {h.count} reference{h.count > 1 ? "s" : ""}</td></tr>)}</tbody></table>
      <p className="muted small">From script/link/img/iframe sources in served HTML. Third-party hosts are inventory only — not scanned.</p></div>}
    {s.internalPaths?.length > 0 && <div className="card"><h3>Internal path samples (showing {s.internalPaths.length} of {s.internalPathTotal ?? s.internalPaths.length})</h3>
      <p className="mono">{s.internalPaths.join(" · ")}</p>
      <p className="muted small">Anchor hrefs observed on the scanned page; not crawled in Tier 1.</p></div>}
    {s.jsBundles?.length > 0 && <div className="card"><h3>JS bundle deep-dive ({s.jsBundles.length} same-host bundle{s.jsBundles.length > 1 ? "s" : ""} fetched, 512 KB cap each)</h3>
      {s.jsBundles.map((b, i) => <div key={i}>
        <p className="mono small">{b.scriptUrl} · {Math.round(b.bytes / 1024)} KB{b.truncated ? " (truncated at cap)" : ""}{b.bundler ? ` · ${b.bundler}` : ""}</p>
        <p className="muted small">
          {b.endpoints.length ? <>Endpoints: <span className="mono">{b.endpoints.join(" · ")}</span><br /></> : null}
          {b.routes.length ? <>Client routes: <span className="mono">{b.routes.join(" · ")}</span><br /></> : null}
          {b.chunks.length ? <>Chunks: <span className="mono">{b.chunks.join(" · ")}</span><br /></> : null}
          {b.hostnames.length ? <>Hardcoded hosts: <span className="mono">{b.hostnames.join(" · ")}</span><br /></> : null}
          {b.featureFlags.length ? <>Feature flags: <span className="mono">{b.featureFlags.join(" · ")}</span><br /></> : null}
          {b.debugSignals.length ? <>Debug leftovers: {b.debugSignals.join("; ")}<br /></> : null}
          Source map: {b.sourceMap ? <span className="mono">{b.sourceMap}</span> : "none referenced"}{b.sourceMapStatus ? ` · HEAD check HTTP ${b.sourceMapStatus} (body not downloaded)` : ""}
        </p></div>)}
      <p className="muted small">Same-host bundles only; cross-host scripts are inventoried, never fetched. Endpoints/routes observed, not probed.</p></div>}
    {scan.profile?.waf?.length > 0 && <div className="card"><h3>CDN / WAF detected</h3>
      <table><tbody>{scan.profile.waf.map((w) => <tr key={w.name}><td>{w.name}</td><td>{w.kind}</td><td className="mono small">{w.evidence}</td></tr>)}</tbody></table>
      <p className="muted small">Edge filtering may block or alter Tier 2 canaries; a clean result behind a WAF is weaker evidence.</p></div>}
    {scan.profile?.graphql?.detected && <div className="card"><h3>GraphQL surface (passive fingerprint)</h3>
      <p className="muted small">{scan.profile.graphql.signals.join("; ")}. No GraphQL query was sent in Tier 1 — introspection testing is verified-only (Phase 2B).</p></div>}
    {scan.profile?.dkim?.length > 0 && <div className="card"><h3>DKIM selectors probed ({scan.profile.dkim.length} common names, DoH TXT)</h3>
      <table><tbody>{scan.profile.dkim.map((d) => <tr key={d.selector}><td className="mono">{d.selector}</td><td>{d.record ? (d.record.revoked ? "revoked (empty p=)" : `${d.record.keyType}${d.record.keyBits ? ` ~${d.record.keyBits}-bit` : ""}`) : "not found"}</td></tr>)}</tbody></table>
      <p className="muted small">Custom selectors are not discoverable passively; “not found” is not proof DKIM is absent.</p></div>}
    {s.takeover?.length > 0 && <div className="card"><h3>Subdomain takeover candidates (DNS-only)</h3>
      <table><tbody>{s.takeover.map((t) => <tr key={t.subdomain}><td className="mono">{t.subdomain}</td><td className="mono small">CNAME → {t.cname}</td><td>{t.service}</td><td>{t.dangling ? "dangling — verify manually" : "target resolves"}</td></tr>)}</tbody></table>
      <p className="muted small">Checked via DNS only; no HTTP request was sent to discovered hosts. A dangling record is a candidate, not proof of takeover.</p></div>}
  </div>);
}
