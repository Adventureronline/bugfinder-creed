import ApiKeyCreator from "../../components/ApiKeyCreator.js";
import { V1_ROUTES, MAX_BATCH_URLS } from "../../lib/developer-api.js";
import { DEFAULT_RATE_PER_DAY, MAX_KEYS_PER_IP_PER_DAY } from "../../lib/api-keys.js";

export const metadata = { title: "Developers — BugFinder Creed API" };

const CURL_SCAN = `curl -X POST https://bugfinder-creed.vercel.app/api/v1/scan \\
  -H "Authorization: Bearer $BFC_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"url":"https://example.com"}'`;

const CURL_BATCH = `curl -X POST https://bugfinder-creed.vercel.app/api/batch \\
  -H "Authorization: Bearer $BFC_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"urls":["https://example.com","https://example.org"]}'`;

const ACTION_YAML = `- uses: Adventureronline/bugfinder-creed/action@main
  with:
    url: https://your-deployment.example.com
    api-key: \${{ secrets.BFC_API_KEY }}
    fail-on: high`;

export default function Developers() {
  return (<div>
    <p className="badge conf-confirmed">Phase 3C · developer platform</p>
    <h1>Developer API</h1>
    <p className="lede">Programmatic Tier 1 passive scans, verified-host Tier 2, batch mode, a GitHub Action and a CLI — all behind API keys with a daily quota. An API key authenticates you and meters usage; it never widens scope. Tier 2 still requires an ownership-verified exact host, exactly like the web UI.</p>

    <div className="card"><h3>1. Create an API key</h3>
      <p className="muted">Keys look like <span className="mono">bfc_live_…</span>, are shown exactly once, and only their sha256 hash is stored. Default quota {DEFAULT_RATE_PER_DAY} scans/day per key (UTC day; batch counts one unit per URL). Self-serve creation is capped at {MAX_KEYS_PER_IP_PER_DAY} keys/day/IP. Revoke any time with <span className="mono">DELETE /api/keys</span> presenting the key itself.</p>
      <ApiKeyCreator />
    </div>

    <div className="card"><h3>2. Call the API</h3>
      <p className="muted">Authenticate every v1/batch call with <span className="mono">Authorization: Bearer $BFC_API_KEY</span>. Unauthenticated calls return 401 with a pointer back here. Responses carry <span className="mono">X-RateLimit-Limit/Remaining/Reset</span> and an <span className="mono">x-request-id</span>. Machine-readable spec: <a href="/api/v1/openapi.json">/api/v1/openapi.json</a> (OpenAPI 3.1, generated from the route constants).</p>
      <pre className="mono" style={{ overflowX: "auto" }}>{CURL_SCAN}</pre>
      <pre className="mono" style={{ overflowX: "auto" }}>{CURL_BATCH}</pre>
      <table><tbody>
        {V1_ROUTES.map((r) => (
          <tr key={`${r.method} ${r.path}`}>
            <td className="mono">{r.method.toUpperCase()}</td>
            <td className="mono">{r.path}</td>
            <td>{r.summary}{r.auth ? "" : " (no auth)"}{r.quota ? " · consumes quota" : ""}</td>
          </tr>))}
      </tbody></table>
      <p className="muted small">Batch mode scans up to {MAX_BATCH_URLS} URLs sequentially and returns a per-URL summary with private-by-link report paths; partial failures are listed, never silently dropped. Try it in the browser at <a href="/batch">/batch</a>.</p>
    </div>

    <div className="card"><h3>3. GitHub Action</h3>
      <p className="muted">Scan a preview/production deployment in CI and fail the job at a severity threshold. The action writes a findings table to the job summary and exposes scan-id / findings-count / highest-severity / report-url outputs. Store the key as a repository secret.</p>
      <pre className="mono" style={{ overflowX: "auto" }}>{ACTION_YAML}</pre>
      <p className="muted small">A manual-trigger example workflow ships in the repo at <span className="mono">.github/workflows/example-scan.yml</span> — it never runs on push/PR by itself.</p>
    </div>

    <div className="card"><h3>4. CLI</h3>
      <pre className="mono" style={{ overflowX: "auto" }}>{`export BFC_API_KEY=bfc_live_…
bugfinder-creed scan https://example.com --fail-on high
bugfinder-creed scan example.com --json
bugfinder-creed tier2 https://your-verified-host.example/lab`}</pre>
      <p className="muted small">The CLI is package-ready in the repo (<span className="mono">cli/bugfinder-creed.mjs</span>, bin entry <span className="mono">bugfinder-creed</span>) but not yet published to npm — until then run it as <span className="mono">node cli/bugfinder-creed.mjs scan …</span> from a clone. Exit codes: 0 below threshold, 1 threshold met, 2 usage/API error. For bug-bounty program scope, the self-hosted runner (<span className="mono">runner/run.mjs</span>) remains the tool — the hosted API never scans third-party bounty targets.</p>
    </div>

    <div className="card"><h3>Rules that do not bend</h3>
      <ul>
        <li>Tier 1 is passive and bounded (≤20 target requests, SSRF-hardened egress, identifying User-Agent) for any public URL.</li>
        <li>Tier 2 is active and verified-host only, scope re-checked per request; denied runs return 403 with reasons and send nothing.</li>
        <li>Quota is consumed only after input validation (and, for Tier 2, after the scope gate allows the run) — malformed or denied requests do not burn your allowance.</li>
        <li>Reports are private-by-link; anyone with a link can view that report. No listing endpoint exists.</li>
        <li>A clean report means “no findings from these checks”, never “this site is secure”. Only test systems you own or are authorized to test.</li>
      </ul>
    </div>
  </div>);
}
