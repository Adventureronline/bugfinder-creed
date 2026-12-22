# BugFinder Creed — self-hosted bounty runner (slice 8)

Runs the same Tier 2 engine, agent planner, ML triage, grounded report
generator and bounty-export drafts as the hosted app — from **your**
machine and IP, under a program scope file **you** wrote from the program
brief. The hosted app deliberately never does this: software cannot
confirm that a bounty program authorizes automated scanning, and several
programs prohibit it outright despite wide in-scope lists.

**In-scope does not mean scanner-allowed.** That is the whole design.

## Install

```bash
git clone https://github.com/Adventureronline/bugfinder-creed
cd bugfinder-creed
npm install
```

Node 20+. No new dependencies for the runner. Nuclei is optional and is
never downloaded for you (see below).

## 1. Research the brief first (automation checklist)

Before writing a scope file, read the program brief and answer, from the
brief's own wording:

- [ ] What exactly is in scope? (exact hosts vs `*.wildcards`; note the
      apex is *not* covered by a wildcard here — list it separately)
- [ ] What is explicitly out of scope? (payment, auth/SSO, third-party
      vendor hosts — out-of-scope patterns win in this runner)
- [ ] **Are automated tools/scanners allowed?** Search the brief for
      "automated", "scanner", "tools", "AI-generated". Many programs say
      automated scanning is strictly prohibited and automated submissions
      are not rewarded — if so, stop: set `automationAllowed: false` and
      do not use this runner on that program. If the brief is silent, that
      is `"unknown"`, and the runner refuses. Only an explicit allowance
      is `true`.
- [ ] Identification requirements? (custom User-Agent suffix and/or a
      header like `X-Bug-Bounty: <username>` — put them in
      `identification`; credential/host headers are rejected)
- [ ] Rate limits? Set `rateLimitPerSec` at or below the brief's limit
      (default 2, hard cap 5) and `maxRequests` (default 120, cap 300).
- [ ] Testing restrictions? (no DoS/brute-force/exploitation is already
      absent from this codebase; check for program-specific bans too)

## 2. Write the program scope file

Copy `programs/TEMPLATE.json` to `programs/<program>.json` and replace
every `REPLACE` placeholder. The template ships with
`automationAllowed: "unknown"`, so it refuses to run until you have done
the research above — that is intentional.

```jsonc
{
  "program": "Example Program",
  "platform": "Bugcrowd",
  "briefUrl": "https://bugcrowd.com/engagements/example",
  "inScope": ["*.example.com", "example.com"],
  "outOfScope": ["payments.example.com"],
  "automationAllowed": true,           // ONLY if the brief allows automated tools
  "automationNotes": "Brief: 'automated tools allowed at <=5 req/s with X-Bug-Bounty header'",
  "identification": {
    "userAgentSuffix": "Bugcrowd-<your-username>",
    "headers": { "X-Bug-Bounty": "<your-username>" }
  },
  "rateLimitPerSec": 2,
  "maxRequests": 120,
  "attestation": {
    "confirmedBy": "<your name/handle>",
    "date": "2026-12-22",
    "statement": "I read the program brief; the target is in scope and automated testing is allowed under the program rules."
  }
}
```

`programs/lab-local.json` is a worked example against this project's own
verified lab host (attestation still a REPLACE placeholder).

## 3. Dry-run (default — zero target requests)

```bash
node runner/run.mjs --program programs/<program>.json --target https://app.example.com/
# or: npm run runner -- --program programs/<program>.json --target https://app.example.com/
```

Prints the program, scope decision with reasons, budgets, planner and
identification, and sends **nothing**. Automation `false`/`"unknown"`,
out-of-scope targets, sensitive TLDs (.gov/.mil/.gov.in/.nic.in/.edu),
private IPs, non-80/443 ports, embedded credentials and denylisted
state-changing paths (/logout, /delete, …) are all refused here too.

## 4. Real run (two flags + attestation, all required)

```bash
node runner/run.mjs --program programs/<program>.json \
  --target https://app.example.com/search?q=test \
  --confirm --i-have-authorization [--planner agent|baseline] [--out dir] [--nuclei]
```

Gates, in order: scope file validates → `automationAllowed === true` →
target in scope (out-of-scope wins; every hosted scope rule still
applies, re-checked per request including redirect hops) → complete
attestation (no REPLACE placeholders) → both flags. The crawl stays on
the exact target host even under a wildcard program scope.

Checks are the hosted Tier 2 set: bounded crawl, reflected-XSS canary,
SQLi differential (no extraction), open-redirect proof, exposed-file
checks (contents never stored), directory-listing/verbose-error.
GET only (documented opt-in POST exceptions below), no script payloads,
hard request/rate/time budgets, stop after repeated 5xx. Tier 3
techniques do not exist here.

### Phase 2B advanced options (authenticated + API)

```bash
export BFC_AUTH_A=$'Cookie: session=<your-test-account-A>'
export BFC_AUTH_B=$'Cookie: session=<your-test-account-B>'
node runner/run.mjs --program programs/<program>.json \
  --target https://app.example.com/ \
  --har recording.har --openapi spec.json \
  --idor-a-url https://app.example.com/api/notes/1 \
  --idor-b-url https://app.example.com/api/notes/2 \
  --graphql --cors-deep [--rate-limit --rate-limit-path /health] \
  --confirm --i-have-authorization
```

- `--har` / `--openapi`: seed import, parsed locally. HAR cookie/token
  values and POST bodies are stripped (header names only); OpenAPI is
  JSON-only (YAML is a known limit). Seeds cap at 50, same-host and
  scope-checked before queueing.
- Test-account auth: env `BFC_AUTH_A` / `BFC_AUTH_B` preferred
  (`Name: value` lines) so secrets stay out of shell history;
  `--auth-a-header "Name: value"` / `--auth-b-header` also work
  (repeatable, flags override env). Values are memory-only — never
  written to report/bounty/audit outputs (header names only).
- `--idor-a-url` + `--idor-b-url`: two-account IDOR differential
  (6 GETs: owner/cross/unauthenticated per object; bodies hashed,
  never stored; probable only).
- `--graphql [--graphql-path /graphql]`: one fixed read-only
  introspection POST (the GET-only exception), cap 1 request.
- `--cors-deep`: evil/null/suffix-trick/http-downgrade Origin variants,
  cap 4 GETs, no credentials sent.
- `--rate-limit [--rate-limit-path /path]`: opt-in only (default off);
  ≤20 GETs to a harmless path, stops on 429/5xx.

### Phase 3B deeper checks (all opt-in, default off)

```bash
node runner/run.mjs --program programs/<program>.json \
  --target https://app.example.com/ \
  --stored-xss --dom-xss --auth-hardening \
  --logout-url https://app.example.com/logout \
  --protected-url https://app.example.com/account \
  --openapi spec.json --api-fuzz \
  --mass-assignment-url https://app.example.com/api/profile --mass-assignment-post \
  --blind-ssrf --canary-base https://bugfinder-creed.vercel.app \
  --confirm --i-have-authorization
```

- `--stored-xss [--stored-submit-url … --stored-listing-url … --stored-param comment]`:
  non-script canary submit (≤2) + listing re-fetch; confirmed only if
  persisted unescaped; cleanup guidance in the finding.
  `--stored-xss-post` separately allows POST forms (state-changing).
- `--dom-xss`: static source→sink analysis on ≤3 same-host bundles
  (candidate only, nothing executed).
- `--auth-hardening`: session-cookie Domain/Path scope; optional
  reset-token sample via env `BFC_RESET_TOKEN_SAMPLE` (pattern only,
  value never stored or written to outputs).
- `--logout-url` (+ `--protected-url`, needs Account A auth):
  logout-invalidation check — the **single denylist exception**, for
  that exact user-supplied URL only. Your test session will log out.
- `--api-fuzz`: type-confusion + OPTIONS/HEAD probes derived from
  `--openapi` operations/seeds (≤10 requests).
  `--mass-assignment-url` + `--mass-assignment-post`: one harmless
  `bfc_probe:true` POST to the designated endpoint (separate opt-in;
  no privileged field is ever sent).
- `--blind-ssrf --canary-base <origin>`: signed canary tokens are
  minted/polled via that deployment's `/api/canary/*` endpoints and
  injected into URL-like params (cap 3). A recorded hit confirms
  server-side fetching. The canary returns fixed text; only hashes
  are stored server-side.

### Phase 4A DOM execution proof (`--dom-exec`, runner-only)

The hosted app never executes target JavaScript (free-tier serverless
cannot run a real browser reliably; hosted DOM findings stay static
candidates). Execution proof happens here, with a real browser on
your machine:

```bash
npm install --save-dev playwright-core   # no browser download
node runner/run.mjs --program programs/<program>.json \
  --target https://app.example.com/ --dom-xss --dom-exec \
  --confirm --i-have-authorization
```

- Uses your installed Google Chrome (channel `chrome`) or
  `BFC_CHROME_PATH=/path/to/chrome`. Nothing is auto-downloaded; if
  playwright-core/Chrome is absent the check skips with instructions
  and static candidates are unchanged.
- Same gates as every runner check (automation + attestation +
  `--confirm --i-have-authorization`); dry-run sends zero navigations.
  Every injection URL is scope-checked before launch; out-of-scope
  subresources are aborted. ≤5 pages, 15s/page, stops at first proof.
- A benign canary (marker element + hook call, nothing exfiltrated) is
  injected via hash/search points from the static sources found.
  **Confirmed** = hook executed in-page; **probable** = marker reached
  the DOM without observed execution; **inconclusive** = neither
  (not proof of safety). `--dom-exec-screenshot` saves local PNGs.
- Practice on the lab twins: `--target https://bugfinder-creed.vercel.app/lab/dom-exec`
  (vulnerable) vs `/lab/dom-exec-safe` (textContent), with the
  lab-local program file.

### Phase 4B auth flow (`--auth-flow`, env-only credentials)

Form login with your own test accounts. Credentials come **only from
environment variables** — `BFC_TEST_USER_A` / `BFC_TEST_PASS_A` and
optionally `BFC_TEST_USER_B` / `BFC_TEST_PASS_B` (rename with
`--test-user-a-env NAME` etc.). There is deliberately no flag that
accepts a username/password value, so secrets stay out of shell
history and process lists. Values are memory-only: never written to
report/bounty/audit outputs (account labels, paths, statuses and
cookie names only).

```bash
export BFC_TEST_USER_A=... BFC_TEST_PASS_A=...
export BFC_TEST_USER_B=... BFC_TEST_PASS_B=...   # optional, for IDOR
node runner/run.mjs --program programs/<program>.json \
  --target https://app.example.com/ --auth-flow \
  --login-url https://app.example.com/login \
  --protected-url https://app.example.com/account \
  --transfer-url https://app.example.com/transfer \
  --confirm --i-have-authorization
```

- Login-form discovery (password + username/email fields, hidden CSRF
  token replayed), one urlencoded POST per account, memory-only
  cookie jar, manual scope-checked redirects (POST never re-sent).
  Captured sessions feed `--idor` and auth checks when no manual
  `BFC_AUTH_A/B` headers were supplied.
- **Caps**: at most 3 login attempts per run total, failed credentials
  never retried; MFA/CAPTCHA stops the flow for a manual step (never
  bypassed); lockout/rate-limit signals stop the whole flow.
- Checks: login/state-changing-form CSRF tokens with SameSite
  interplay (forms inspected, never submitted), session fixation,
  session lifetime hints, post-login cookie flags. Concurrent-session
  behaviour is not tested (needs a second login as the same account).
- Dry-run shows which accounts are configured (env var names only) and
  sends zero requests; missing Account A env vars refuse the run.
- Practice on the lab twins (`/lab/login` vs `/lab/login-safe`,
  `/lab/transfer` vs `/lab/transfer-safe`); fake lab accounts are
  documented on the `/lab` page only.

### Optional curated Nuclei (`--nuclei`)

Only if a `nuclei` binary is already on your PATH (never downloaded,
templates never fetched by us) and the program allows automation.
Allowlist-only tags (`misconfig,exposure,cve`), intrusive categories
excluded (`dos,fuzz,bruteforce,intrusive,default-login,headless,code,…`),
severity capped at high, rate/concurrency capped, interactsh disabled,
no retries, identification headers sent. Matches become **candidate**
findings — leads to verify manually, never confirmed. If the binary is
absent, the run notes the skip and continues.

## Multi-step workflow testing (Phase 5A, opt-in)

Designate an ordered workflow (cart → details → pay → confirm shape) in a JSON file and the runner tests whether the server enforces it: baseline flow with a memory-only cookie jar and `{{variable}}` substitution from `extract` (regex or JSONPath-lite `$.order.id`), then fresh-session adversarial variants — **step-skip** (final step first), **price/quantity tamper** (low/negative value in the designated numeric step), **step replay** (consumed coupon/token step repeated), and **order inversion** only if `checks.orderInversion` is set in the definition.

```bash
node runner/run.mjs --program programs/lab-local.json \
  --target https://bugfinder-creed.vercel.app/lab \
  --workflow programs/workflow-lab.json            # dry-run: plan only
node runner/run.mjs --program programs/lab-local.json \
  --target https://bugfinder-creed.vercel.app/lab \
  --workflow programs/workflow-lab.json \
  --confirm --i-have-authorization                 # real run
```

`programs/workflow-lab.json` targets the vulnerable lab checkout twin (`/lab/checkout/*`: skip-to-confirm, coupon replay and price tamper all accepted); change `checkout` to `checkout-safe` in the step URLs for the fixed twin (all verdicts clean). The lab twins keep in-memory state keyed by session cookie (per-instance, ephemeral).

Rules: caps **≤8 steps / ≤30 workflow requests**; POSTs happen **only inside your designated workflow**; denylisted path segments are refused except your exact designated step URLs, and every other scope rule (program pattern, scheme, port, private/internal, sensitive TLD) is re-checked per request — a step outside program scope refuses the run, dry-run included. The dry-run plan shows step methods/paths and variable names only. Parameter, extracted and cookie values never appear in the plan, logs, audit file or any output. **Safe test data only** — designated steps are state-changing by design, and the same automation/attestation/dual-flag gates as every real run apply.

## Race-condition checks (Phase 5B, opt-in)

Designate ONE endpoint and state how many times it may legitimately succeed **in total**; the runner fires identical requests in one synchronized parallel burst (Account A auth rides along) and flags a **probable** race (CWE-362) if successes exceed your stated limit.

```bash
node runner/run.mjs --program programs/lab-local.json \
  --target https://bugfinder-creed.vercel.app/lab \
  --race-url https://bugfinder-creed.vercel.app/lab/redeem \
  --race-expected 1 --race-count 10 \
  --race-param coupon=LABRACE --race-param runId=<fresh-value-every-run>
  # dry-run: plan only (method/path/count/expected/param NAMES)
# add --confirm --i-have-authorization for the real burst;
# change redeem to redeem-safe for the fixed twin (exactly one success)
```

Flags: `--race-url` + `--race-expected <n>` (required pair), `--race-count` 2–20 (default 10), `--race-bursts` 1–2 (default 1, no retry loops), `--race-method GET|POST` (default POST), `--race-variant single-use|limit-overrun`, `--race-param name=value` (repeatable), `--race-success-includes <text>` success marker (else JSON `ok/success/redeemed` booleans, else bare 2xx). A 5xx storm (≥5 server/network errors in a burst) stops further bursts and the run; exceeding the limit also stops. Zero successes is **inconclusive, never clean** (already consumed / wrong auth / wrong params). The finding is probable, not confirmed — verify repeated granting in the target's own records.

Rules: the endpoint must be in program scope (a denylisted segment on the exact designated URL is the documented exception; anything else outside scope refuses the run, dry-run included). Credential-like parameter names are refused. Parameter values never appear in the plan, logs, audit file or any output. **Safe test data only** — use a test coupon/account you can afford to consume; a won race consumes it repeatedly by design. Lab twins keep in-memory state keyed by `runId` (per-instance, ephemeral; on serverless hosting parallel requests may hit different instances, so hosted counts are a demonstration — local/mock behaviour is the proof).

## GraphQL deep checks (Phase 5C, opt-in)

Probe the GraphQL abuse shapes that survive introspection being off — batching, field-suggestion leakage, depth/alias limits, mutation-over-GET, APQ, and a designated sensitive field's authorization — with read-only `__typename` shapes only. **No real mutation is ever sent.** Hard cap ≤12 GraphQL requests total (planned 7, or 9 with the authz pair); Account A auth rides along except the deliberately unauthenticated authz request.

```bash
BFC_AUTH_A="x-lab-user: alice" node runner/run.mjs \
  --program programs/lab-local.json \
  --target https://bugfinder-creed.vercel.app/lab \
  --graphql-deep-path /lab/graphql-deep \
  --graphql-sensitive-field me.email
  # dry-run: plan only (endpoint/planned requests/sensitive field name)
# add --confirm --i-have-authorization for the real probes;
# change graphql-deep to graphql-deep-safe for the fixed twin (all clean)
```

Flags: `--graphql-deep` (endpoint defaults to `--graphql-path` or `/graphql`), `--graphql-deep-path <path>`, `--graphql-sensitive-field <dotted.path>` (max 6 GraphQL-name segments, no arguments/fragments/meta-fields; designate a field that **should** require auth — data returned unauthenticated is a probable CWE-862 finding, and the value itself is never recorded, presence/type only). Findings: `tier2.graphql.batching` / `.field-suggestions` / `.get-mutation` (confirmed behaviour), `.depth-limit` / `.alias-amplification` (probable — no exhaustion attempted), `.authz-field` (probable); APQ `PersistedQueryNotFound` is a coverage note only. Rules: endpoint must be in program scope (outside scope refuses the run, dry-run included); response bodies and sensitive values never appear in the plan, logs, audit file or any output. Lab twins are fake endpoints with no real mutation on either side.

## File-upload + SSTI/XXE canaries (Phase 6A, opt-in)

Designated endpoints only, harmless markers only, same automation/attestation/scope gates (outside-scope designated endpoints refuse the run, dry-run included; a denylisted segment on the exact designated URL is the documented exception).

```bash
node runner/run.mjs \
  --program programs/lab-local.json \
  --target https://bugfinder-creed.vercel.app/lab \
  --upload-url https://bugfinder-creed.vercel.app/lab/upload \
  --ssti-url https://bugfinder-creed.vercel.app/lab/render --ssti-param name \
  --xxe-url https://bugfinder-creed.vercel.app/lab/xml
  # dry-run: plan only (endpoints/field/planned requests)
# add --confirm --i-have-authorization for the real canaries;
# use the -safe twins (upload-safe/render-safe/xml-safe) for all-clean
```

Flags: `--upload-url <url>` + `--upload-field <name>` (default `file`), optional `--upload-listing-url <url>` / `--upload-served-base <url>`; `--ssti` alone probes ≤6 discovered params, `--ssti-url <url> --ssti-param <name>` designates one; `--xxe-url <url>`, external entity only with `--xxe-canary-base <origin>` (or `--canary-base`), `--xxe-no-external-canary` disables it. Caps: ≤4 uploads (≤9 upload requests incl. served-back/listing), ≤6 SSTI params (≤4 probes each), ≤2 XXE POSTs. **No code is ever uploaded** (marker text + script-shaped SVG comment), SSTI probes are arithmetic only, XXE sends one internal entity plus optionally our signed canary URL — no billion-laughs, parameter entities or `file://`. Findings include cleanup guidance naming the canary files; delete them from target storage after the run. Response bodies never appear in plan/logs/audit/outputs.

## Cache poisoning + WebSocket checks (Phase 6B, opt-in)

Designated URL/endpoint only, same automation/attestation/scope gates (outside-scope designated endpoints refuse the run, dry-run included; a denylisted segment on the exact designated URL is the documented exception).

```bash
node runner/run.mjs \
  --program programs/lab-local.json \
  --target https://bugfinder-creed.vercel.app/lab \
  --cache-url https://bugfinder-creed.vercel.app/lab/cache \
  --websocket-url wss://bugfinder-creed.vercel.app/lab/ws
  # dry-run: plan only (endpoints/planned requests)
# add --confirm --i-have-authorization for the real probes;
# use the -safe twins (cache-safe/ws-safe) for all-clean;
# Account A auth via BFC_AUTH_A="x-lab-user: alice" for the safe ws twin
```

Flags: `--cache-url <url>` + optional `--cache-authenticated` (marks the page authenticated-looking for Cache-Control analysis); `--websocket-url <url>` + optional `--websocket-no-auth-expected` (public socket). Caps: ≤10 cache GETs, ≤6 WebSocket probes. **Cache isolation:** every unkeyed-header canary (`X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`, `Forwarded`; harmless `.example.invalid` values) carries a **unique `bfc_cb` cache-buster** shared only by its poison/verify pair, so only our isolated cache key can be affected and real users are never served the canary. A cache that ignores the query string entirely would not be buster-isolated — that caveat is in every report, and verdicts cap at probable (CWE-444; authenticated-cacheable CWE-525). **WebSocket full mode (runner):** raw HTTP Upgrade handshakes with full Origin/auth control (cross-origin + Account A = CSWSH shape CWE-352; origin validation CWE-1385; unauthenticated CWE-862) plus a native WebSocket echo canary (Node 22+ global; the browser-style API cannot set headers, so echo is unauthenticated/headerless by construction). Hosted mode is handshake-probe only. Lab ws twins are HTTP mocks (Next handlers cannot complete an upgrade); real frames are proven against a local fixture in tests. Bodies/auth/message values never appear in plan/logs/audit/outputs.

## Outputs (local files only — never auto-submitted)

Default `runner-output/<host>-<timestamp>/` (or `--out <dir>`):

| File | Contents |
|---|---|
| `report.json` | Full Tier 2 report (findings, triage, planner trace, coverage) |
| `grounded-report.md` | Citation-grounded narrative (validator-checked) |
| `bounty-hackerone.md` | HackerOne-style draft — confirmed only, probable watermarked |
| `bounty-bugcrowd.md` | Bugcrowd-style draft — same rules |
| `audit.log` | Plan/gate/start/finish decisions, request counts; no secrets, no query strings |

Review everything manually before submitting anything, anywhere. A
clean report means "no findings from these checks", never "secure".

## Safety rules (non-negotiable)

- Only test targets you are authorized to test, under the program's
  current brief. Scope changes — re-read before each run.
- The attestation records *your* claim; it does not manufacture
  authorization, and neither does this tool.
- Respect rate limits and identification requirements; stop if the
  program asks, if you hit other users' data, or if anything looks
  destructive — then report through the program's own channel.
- Never point this at a program whose brief bans automated tools, even
  if the target is listed in scope.

## Related: developer API, Action, CLI (Phase 3C)

For hosted Tier 1 scans and verified-host Tier 2 from your own tooling,
see the developer platform: API keys + v1 API + OpenAPI spec at
`/developers` on the deployment, batch mode at `/batch`, a composite
GitHub Action in `action/`, and the CLI in `cli/bugfinder-creed.mjs`
(`scan`/`tier2` commands, `BFC_API_KEY` env auth). None of those change
this runner's role: bug-bounty program-scope active testing still runs
only here, from the hunter's own machine, behind the automation and
attestation gates above — the hosted API never scans third-party bounty
targets, and an API key never widens Tier 2 scope.

## Phase 7A: stateful auth crawl + authorization matrix

`--auth-crawl` crawls per identity (unauth/A/B, ≤10 pages each) with
the auth-flow cookie jar or `BFC_AUTH_A/B` headers attached; logout
links are never followed, session expiry is detected and labelled,
and per-role route profiles are compared in the report.
`--authz-matrix` runs unauth/A/B × object endpoints (the
`--idor-a-url/--idor-b-url` pair plus discovered object URLs, ≤6)
× GET with horizontal/vertical verdicts (hash-only bodies). Both are
opt-in, need an authenticated identity (`--auth-flow` with env
credentials or auth headers), and sit behind the same program-scope,
automation and attestation gates. Every report also carries the
Phase 7A scope-policy snapshot + decision log, redacted replay
corpus, and coverage ledger. Lab proof: `--idor-a-url
https://bugfinder-creed.vercel.app/lab/authz/1 --idor-b-url
https://bugfinder-creed.vercel.app/lab/authz/2 --authz-matrix`
(vulnerable) vs `/lab/authz-safe/*` (owner-only, clean).

## Phase 7B: audit families

`--audit7b` (passive families) or endpoint flags
(`--audit7b-traversal-url/-param`, `-injection-url/-field`,
`-host-url`, `-host-reset-url`, `-cache-deception-url`,
`-oauth-url`, `-discovery-url`, `-reset-check-url`, `-mass-url`,
`-unauth-url`, `-proto-url`, `-hpp-url/-param`, `-rate-url`) or
`--audit7b-file <json>` for the full grouped config. One grouped
opt-in, user-designated endpoints per family, ≤40 requests total,
behind the same program-scope/automation/attestation gates;
designated endpoints outside program scope refuse even dry-run.
Canary safety: traversal targets a public-file shape/lab marker
only, host/reset/rate-limit probes use `example.invalid`
identities, OAuth redirects are never followed and no code is
exchanged, the reset token sample comes from env
`BFC_RESET_TOKEN_SAMPLE` only (never a flag, never in
plan/audit/outputs), sensitive rate-limit is ≤10 invalid attempts
and stops on any lockout signal. Dry-run prints families, paths
and planned count only. Lab proof: point the flags at
`https://bugfinder-creed.vercel.app/lab/audit7b/*` (vulnerable)
vs `/lab/audit7b-safe/*` (clean) under a program file that allows
that host (see `programs/lab-local.json` shape).
