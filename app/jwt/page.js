"use client";
import { useMemo, useState } from "react";
import { analyzeJwt, sampleTokens } from "../../lib/jwt.js";

const SEV = { high: "sev-high", medium: "sev-medium", low: "sev-low", info: "sev-info" };

export default function JwtPage() {
  const [token, setToken] = useState("");
  const samples = useMemo(() => sampleTokens(), []);
  const result = useMemo(() => (token.trim() ? analyzeJwt(token) : null), [token]);

  return (<div>
    <p className="badge conf-informational">Phase 2A · client-side only</p>
    <h1 style={{ fontSize: 40 }}>JWT analyzer</h1>
    <p className="lede">Paste a JSON Web Token to decode it and check for the classic flaws: <span className="mono">alg=none</span>, missing expiry, over-long lifetimes, <span className="mono">kid</span>/<span className="mono">jku</span> injection surfaces, sensitive claims. <strong>The token never leaves your browser</strong> — analysis is pure local code (<span className="mono">lib/jwt.js</span>), no request is sent and nothing is stored. Signature validity cannot be checked without the issuer&apos;s key, and this tool never claims otherwise.</p>
    <div className="card">
      <textarea value={token} onChange={(e) => setToken(e.target.value)} rows={5} spellCheck={false}
        placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature"
        aria-label="JWT to analyze"
        style={{ width: "100%", boxSizing: "border-box", background: "#0d1220", border: "1px solid var(--line)", borderRadius: 10, color: "var(--text)", padding: 14, fontFamily: "var(--mono)", fontSize: 13 }} />
      <p className="muted small">Try a locally generated sample (fake data):{" "}
        {samples.map((s) => <button key={s.label} onClick={() => setToken(s.token)} style={{ marginRight: 8 }}>{s.label}</button>)}
      </p>
    </div>
    {result && !result.ok && <div className="err" role="alert">{result.error}</div>}
    {result?.ok && (<div>
      <div className="grid">
        <div className="card"><h3>Header</h3><pre className="mono" style={{ whiteSpace: "pre-wrap" }}>{JSON.stringify(result.header, null, 2)}</pre></div>
        <div className="card"><h3>Payload</h3><pre className="mono" style={{ whiteSpace: "pre-wrap" }}>{JSON.stringify(result.payload, null, 2)}</pre>
          <p className="muted small">Signature segment: {result.signatureBytes >= 0 ? `${result.signatureBytes} byte(s)` : "invalid base64url"} — not verified (no issuer key).</p></div>
      </div>
      <div className="card"><h3>Issues ({result.issues.length})</h3>
        {result.issues.length ? <ul>{result.issues.map((i) => (
          <li key={i.id}><span className={`badge ${SEV[i.severity] || "sev-info"}`}>{i.severity}</span><strong>{i.title}</strong>
            <div className="muted small">{i.detail}</div></li>))}
        </ul> : <p className="muted">No structural issues found. That is not proof the token or its verifier is secure.</p>}
      </div>
    </div>)}
  </div>);
}
