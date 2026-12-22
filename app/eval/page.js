export default function Eval() {
  return (<div><h1 style={{ fontSize: 40 }}>Evaluation</h1>
    <div className="card"><h3>Slice 1 status — honest version</h3>
      <p>Deterministic checks are covered by unit tests in the repository (<span className="mono">npm test</span>): SSRF/IP policy, URL validation, header/CSP/cookie/CORS rules, secret masking, fingerprinting, library version extraction, fingerprint stability.</p>
      <p className="muted">No lab benchmark numbers are claimed yet. Publishing invented metrics would make this exactly the joke scanner it is designed not to be.</p>
      <p>Slice 5 ML triage is the first measured component: fixture-family dataset (labels by construction, not field data), family-held-out split, logistic regression + MLP vs the deterministic baseline, failures published. Full model card: <a href="/models">/models</a>.</p></div>
    <div className="card"><h3>Planned benchmark (pre-registered)</h3><ul>
      <li>Own paired vulnerable/fixed fixture apps (exact labels, held-out variants) — headline eval.</li>
      <li>Self-hosted OWASP Juice Shop / DVWA / WebGoat / OWASP Benchmark in CI for Tier 2; public demos are never scanned.</li>
      <li>Per-class precision/recall with n shown; Confirmed-class false positives target = 0 on secure halves; SSRF/scope suite target = 0 bypasses; re-scan Open→Fixed ≥ 95%.</li>
      <li>Excluded by terms: PortSwigger Academy, HackTheBox, TryHackMe (automated/AI use barred).</li></ul></div>
  </div>);
}
