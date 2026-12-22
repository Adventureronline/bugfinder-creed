export const metadata = { title: "Lab fixtures — BugFinder Creed", robots: { index: false, follow: false } };
export default function Lab() {
  return (<div>
    <p className="badge conf-probable">Lab fixtures · fake data only</p>
    <h1 style={{ fontSize: 40 }}>Deliberately vulnerable test pages</h1>
    <p className="lede">These pages exist so Tier 2 active checks can be proven end-to-end on this host (which is ownership-verified). Every fixture is intentional, labelled and contains only fake data. Each vulnerable page has a fixed twin that must come back clean.</p>
    <div className="card"><h3>Fixtures</h3><ul>
      <li><a href="/lab/search?q=widget">/lab/search?q=</a> — reflected XSS (unescaped) · twin <a href="/lab/search-safe?q=widget">/lab/search-safe</a></li>
      <li><a href="/lab/redirect?next=/lab">/lab/redirect?next=</a> — open redirect · twin <a href="/lab/redirect-safe?next=/lab">/lab/redirect-safe</a></li>
      <li><a href="/lab/item?id=1">/lab/item?id=</a> — SQLi differential (fake) · twin <a href="/lab/item-safe?id=1">/lab/item-safe</a></li>
      <li><span className="mono">/lab/.env</span> — fake exposed env file · twin <span className="mono">/lab/.env-safe</span> (404)</li>
      <li><span className="mono">/lab/object/1</span> + <span className="mono">/lab/object/2</span> — IDOR differential (any <span className="mono">x-lab-user</span> reads any object; 1=alice, 2=bob) · twin <span className="mono">/lab/object-safe/1</span> (owner-only 403)</li>
      <li><span className="mono">POST /lab/graphql</span> — GraphQL introspection enabled (fake schema) · twin <span className="mono">POST /lab/graphql-safe</span> (introspection disabled, 403)</li>
      <li><a href="/lab/comment">/lab/comment</a> — stored XSS (canary entries stored, rendered unescaped) · twin <a href="/lab/comment-safe">/lab/comment-safe</a> (escaped)</li>
      <li><a href="/lab/session">/lab/session</a> — session cookie Domain=vercel.app Path=/ · twin <a href="/lab/session-safe">/lab/session-safe</a> (host-only, Path=/lab)</li>
      <li><span className="mono">/lab/protected</span> + <span className="mono">/lab/logout</span> — logout does not invalidate (needs <span className="mono">x-lab-user</span>) · twins <span className="mono">/lab/protected-safe</span> + <span className="mono">/lab/logout-safe</span> (revoked server-side)</li>
      <li><span className="mono">/lab/api/item?id=</span> — API type confusion 500 + OPTIONS advertises PUT/DELETE/TRACE · twin <span className="mono">/lab/api/item-safe</span> (400, safe Allow)</li>
      <li><span className="mono">POST /lab/api/profile</span> — mass assignment (unknown fields echoed) · twin <span className="mono">POST /lab/api/profile-safe</span> (allowlisted fields)</li>
      <li><span className="mono">/lab/fetch?url=</span> — blind SSRF shape (fetches only this deployment&apos;s own signed canary URLs) · twin <span className="mono">/lab/fetch-safe</span> (allowlist)</li>
      <li><a href="/lab/dom-exec">/lab/dom-exec</a> — real DOM XSS flow (location.hash → innerHTML, canary-shaped fragments only) for runner <span className="mono">--dom-exec</span> proof · twin <a href="/lab/dom-exec-safe">/lab/dom-exec-safe</a> (textContent)</li>
      <li><a href="/lab/login">/lab/login</a> — auth flow vulnerable twin: no login CSRF token, session id NOT rotated on login (fixation), SameSite=None, no HttpOnly, 30-day cookie · twin <a href="/lab/login-safe">/lab/login-safe</a> (CSRF token, rotated session, HttpOnly+Secure+SameSite=Lax)</li>
      <li><span className="mono">/lab/account</span> + <span className="mono">/lab/transfer</span> — protected page + state-changing transfer form with NO anti-CSRF token · twins <span className="mono">/lab/account-safe</span> + <span className="mono">/lab/transfer-safe</span> (token required)</li>
      <li><span className="mono">/lab/dom-fixture.js</span> — DOM XSS source→sink text for static analysis (never invoked) with textContent fixed twin in the same bundle</li>
    </ul>
    <script src="/lab/dom-fixture.js"></script>
    <p className="muted">Phase 4B auth-flow fixtures use fake test accounts documented here only: Account A username <span className="mono">alice</span> password <span className="mono">lab-alice-pass</span>; Account B username <span className="mono">bob</span> password <span className="mono">lab-bob-pass</span>. Try the vulnerable twin with login <span className="mono">/lab/login</span>, protected <span className="mono">/lab/account</span>, transfer <span className="mono">/lab/transfer</span> — then the safe twin with <span className="mono">/lab/login-safe</span>, <span className="mono">/lab/account-safe</span>, <span className="mono">/lab/transfer-safe</span>. In the runner, pass them via env <span className="mono">BFC_TEST_USER_A/BFC_TEST_PASS_A</span> (+ <span className="mono">_B</span>), never as flag values.</p>
    <p className="muted">Phase 3B fixtures need the advanced toggles on the <a href="/tier2">Tier 2 page</a> (stored XSS, DOM XSS, auth hardening, API fuzzing, blind-SSRF canary — all opt-in, default off).</p>
    <p className="muted">Phase 2B fixtures need the advanced options on the <a href="/tier2">Tier 2 page</a>: IDOR object URLs A=<span className="mono">/lab/object/1</span> B=<span className="mono">/lab/object/2</span> with auth headers <span className="mono">x-lab-user: alice</span> / <span className="mono">x-lab-user: bob</span>, and the GraphQL toggle pointed at <span className="mono">/lab/graphql</span>.</p>
    <p className="muted">Run Tier 2 against <span className="mono">https://bugfinder-creed.vercel.app/lab</span> from the <a href="/tier2">Tier 2 page</a> and the crawl should find these, confirm the vulnerable twins, and leave the fixed twins clean.</p></div>
  </div>);
}
