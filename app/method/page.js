export default function Method() {
  return (<div><h1 style={{ fontSize: 40 }}>Method</h1>
    <div className="card"><h3>What Tier 1 does</h3><p>One primary fetch (manual redirects, each hop re-validated), one CORS Origin probe, and <span className="mono">/.well-known/security.txt</span>. Analysis of the served response: security headers, CSP quality, cookie flags, mixed content, technology fingerprint (own signatures), JS library versions, context-aware masked secret patterns (public client keys are informational, not high). Public-data enrichment fetched fresh: Cloudflare DNS-over-HTTPS (SPF/DMARC/CAA), RDAP (domain age/registrar), Certificate Transparency subdomains (crt.sh, Cert Spotter fallback), OSV advisories for detected library versions, prioritised by CISA KEV and FIRST EPSS.</p></div>
    <div className="card"><h3>Confidence classes</h3><table><tbody>
      <tr><td><span className="badge conf-confirmed">confirmed</span></td><td>Behaviour proven by the response itself (e.g. arbitrary Origin reflected with credentials, invalid TLS certificate).</td></tr>
      <tr><td><span className="badge conf-probable">probable</span></td><td>Strong signature (e.g. CSP unsafe-inline, session cookie without HttpOnly, secret pattern — masked, never validated against the provider).</td></tr>
      <tr><td><span className="badge conf-candidate">candidate</span></td><td>Version-string match only. Backports and custom builds may already be patched; not proof of exploitability.</td></tr>
      <tr><td><span className="badge conf-informational">informational</span></td><td>Hygiene signals (missing headers, SPF/DMARC/CAA). Tagged “usually out of scope” for bounty programs.</td></tr></tbody></table>
      <p className="muted">Confidence is derived by code. No AI creates, upgrades or deletes findings; this slice contains no AI at all. AI triage/reporting arrives only with labelled evaluation data.</p></div>
    <div className="card"><h3>Safety &amp; scope</h3><ul>
      <li>SSRF-hardened egress: http/https only, ports 80/443, embedded credentials rejected, private/loopback/link-local/metadata IPs blocked (including encoded and IPv4-mapped forms), every resolved address and redirect hop validated, 2 MB / 10 s caps, identifying User-Agent.</li>
      <li>No exposed-file probing, crawling, parameter testing or authenticated access in Tier 1 — those are Tier 2 and will require ownership verification (DNS TXT / well-known file).</li>
      <li>Brute force, DoS, RCE exploitation, database dumping and account bypass are never implemented.</li>
      <li>Discovered subdomains are listed, never scanned. Discovery is not authorization.</li>
      <li>Rate limit: 10 scans/hour/IP.</li>
      <li>Persistence (slice 2): when configured, the redacted report is stored server-side under an unguessable id — private-by-link, no public gallery or listing. Anyone with the link can view it, so don&apos;t share scans of sensitive targets. Re-scans diff against the previous recorded scan of the same host by finding fingerprint; &ldquo;fixed&rdquo; means not observed in the newer scan, not proof of remediation. Without server persistence, reports live only in your browser. SARIF 2.1.0 export is available on every report.</li>
      <li>Known limit: DNS is resolve-validated before fetch, but the connection is not yet IP-pinned, so a fast-rebinding host retains a narrow TOCTOU window. Pinning lands with the isolated worker.</li></ul></div>
    <div className="card"><h3>Attribution</h3><p className="muted">Vulnerability data: OSV (per-source licences, incl. CC-BY 4.0 GHSA data) · CISA KEV (CC0) · EPSS by FIRST.org · DNS via Cloudflare 1.1.1.1 DoH · RDAP via rdap.org · CT data via crt.sh / Cert Spotter by SSLMate (fallback). This product is not endorsed by any of these providers. Non-commercial portfolio project.</p></div>
  </div>);
}
