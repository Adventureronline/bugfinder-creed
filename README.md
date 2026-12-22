# ⚔ BugFinder Creed

**Paste a URL → evidence-backed passive security assessment. No demo score.**

▶ **Live:** https://bugfinder-creed.vercel.app/

BugFinder Creed is an evidence-first bug-bounty-style assessment engine. Slice 1 (live) is Tier 1; slice 2 adds persistence, re-scan diff and SARIF; slice 3 adds the ownership-verification + scope gate, slice 4 adds Tier 2 active checks behind that gate, and slice 5 adds measured ML triage (reorders within confidence class only; model card at `/models`). Tier 1 is a bounded passive scan of any public URL. Active checks (Tier 2) require ownership verification; Tier 3 techniques (brute force, DoS, RCE exploitation, DB dumping, account bypass) are never implemented.

## What a scan returns
- **Provenance** — scan ID, timestamp, ruleset version, target requests used vs budget
- **Target profile** — redirect chain, technology fingerprint with per-signal evidence, JS library versions, TLS certificate (issuer/subject/validity/SANs), RDAP domain age/registrar, observed DNS records (A/AAAA/NS/MX/TXT/SPF/DMARC/CAA), security-relevant header inventory, cookie inventory (names+flags, values masked), parsed `security.txt`
- **Findings** — severity + code-derived confidence (**Confirmed / Probable / Candidate / Informational**), redacted evidence, CWE, impact, remediation, references, bounty-eligibility tag, stable fingerprint. Version-matched CVEs are *Candidates* with backport warnings, prioritised by CISA KEV + FIRST EPSS.
- **Attack surface** — Certificate Transparency subdomains (discovered ≠ authorized), scripts, API-like endpoints observed in HTML (incl. `/youtubei/v1/`-style paths, credential query values redacted), third-party resource-host inventory, internal path samples
- **Coverage & negative results** — what could not be checked and every check that ran clean. No aggregate score.

## Tier 1 checks
Security headers & CSP quality (directive-aware: nonce/`'strict-dynamic'` policies are not false-flagged for `'unsafe-inline'`) · cookie flags · CORS arbitrary-origin reflection (one probe request) · TLS validity/expiry/protocol · DNS SPF/DMARC/CAA · mixed content · context-aware masked secret patterns (public Google client keys in Innertube/Firebase-style config are informational "verify restrictions", not high/revoke; private keys / AWS secret context / Stripe live / GitHub tokens stay high; never validated against providers) · `security.txt` · tech fingerprint (own signatures) · JS library version → OSV advisory match.

Live data, fetched fresh per scan: Cloudflare DoH, RDAP, crt.sh CT logs (SSLMate Cert Spotter unauthenticated first-page fallback when crt.sh times out — unexpired certs only, rate-limited), OSV, CISA KEV, FIRST EPSS. Ruleset `tier1-0.2.0`. Each source degrades to "unavailable" rather than fabricating.

## Safety design
SSRF-hardened egress choke-point: http/https + ports 80/443 only, embedded credentials rejected, private/loopback/link-local/cloud-metadata IPs blocked (incl. encoded & IPv4-mapped forms), all resolved addresses and every redirect hop re-validated, 2 MB / 10 s caps, ≤12 target requests, identifying User-Agent, 10 scans/hour/IP. No crawling, parameter testing or exposed-file probing in Tier 1.

Known limits: scans run synchronously in the API route; DNS is resolve-validated but not yet IP-pinned (narrow rebinding TOCTOU window — pinning lands with the isolated worker).

## Persistence, re-scan diff, SARIF (slice 2)
Set `DATABASE_URL` (Neon Postgres connection string) in the deployment environment to enable server-side report storage; the `scans` table is created idempotently on first use. Without it, the app works exactly as slice 1 — reports live only in the visitor's browser and the UI says so.
- **Private-by-link**: scan ids are 24 hex chars (96 bits, unguessable); there is no listing endpoint or public gallery. Anyone with a report link can view it — don't share scans of sensitive targets. Only the already-redacted report JSON is stored (no raw bodies, no unmasked secrets), capped at 512 KB per report.
- **Re-scan diff**: a saved scan is diffed against the previous recorded scan of the same host by finding fingerprint — new / no longer observed ("fixed" = not seen in the newer passive scan, not proof of remediation) / still open / changed severity-or-confidence.
- **SARIF**: every report downloads as SARIF 2.1.0 (one rule per check, CWE helpUri/tags, level mapping critical/high=error, medium=warning, low/info=note, fingerprint + confidence in properties) alongside JSON/Markdown.

## Ownership verification + scope gate (slice 3)
Tier 2 active checks (slice 4) will only run behind this gate; slice 3 ships the gate itself, no active scanning.
- **Verify** at `/verify`: enter a bare hostname, get a one-time token (48 hex, stored only as a sha256 hash), prove control via DNS TXT at `_bugfinder-creed.<host>` (`bfc-verify=<token>`, checked over Cloudflare DoH) or `https://<host>/.well-known/bugfinder-creed.txt` (fetched through the SSRF policy; redirects to a different host are not followed). Pending tokens expire in 24h; verified status lasts 30 days and is revocable with the token.
- **Exact host only**: verifying `example.com` does not verify `sub.example.com` or `www.example.com`, or vice versa. Verification proves control, not legal authorization to test third-party services the host uses.
- **Scope engine** (`lib/scope.js`, pure + unit-tested): deny-by-default. Allowed only for an exact verified, unexpired host over http/https on ports 80/443. Sensitive TLDs (.gov, .mil, .gov.in, .nic.in, .edu) are excluded from Tier 2 eligibility entirely; private/reserved addresses, embedded credentials and denylisted state-changing paths (/logout, /delete, …) are always denied, with explicit reasons.
- **API**: `POST /api/verify/start` (token shown once), `POST /api/verify/check`, `GET /api/verify/status?host=`, `POST /api/verify/revoke` (token proof), `POST /api/scope/check` (the gate Tier 2 will call). `verifications` + `audit_log` tables auto-create; every start/check/verify/revoke/scope decision is audit-logged without tokens or query strings. Without `DATABASE_URL` these return 503 and Tier 1 is unaffected.
- **Self-verify**: set `BFC_SELF_VERIFY_TOKEN` in the deployment env and this app serves its own `/.well-known/bugfinder-creed.txt`, so the flow can be proven on the deployment's own host.

## Tier 2 active checks (slice 4)
`POST /api/tier2 {url}` runs active proof checks **only** on an ownership-verified exact host: the scope gate is checked before the run and re-checked for every request URL including redirect hops; a deny returns 403 with reasons and sends nothing. Without `DATABASE_URL` there is no verification store, so Tier 2 refuses with an honest 503. Rate limits: 3 runs/hour/IP, 10-minute per-host cooldown. Reports persist private-by-link in `tier2_scans` (`GET /api/tier2/[id]`, UI at `/tier2` and `/tier2/[id]`).
- **Hard budgets**: ≤120 target requests, ≤90s, GET only, ≥200ms between requests (sequential, concurrency 1), 512 KB streamed response cap, stop after 5 consecutive 5xx/network errors, identifying Tier 2 User-Agent, audit-logged start/finish/deny.
- **Checks**: bounded same-host crawl (≤25 pages, depth ≤2, denylisted paths skipped, GET forms only — POST forms recorded, never submitted); reflected-XSS canary on ≤20 params (unique canary with HTML metacharacters, confirmed only on byte-for-byte unescaped reflection; no script payloads); SQLi differential on ≤10 params (single-quote error signature or harmless AND 1=1 / AND 1=2 boolean pair, probable only, no extraction, no time-based); open redirect on redirect-named params (canary `https://example.org/bfc-canary`, confirmed on Location header, never followed off-host); exposed files (≤12 curated paths vs a random-path soft-404 baseline + content signatures — contents are never stored or returned, only status/size/signature type); directory-listing and verbose-error checks from crawl responses.
- **Lab fixtures** at `/lab`: deliberately vulnerable fake pages (reflected XSS, open redirect, fake SQLi differential, fake exposed `/lab/.env`) each with a fixed twin, labelled and noindexed, containing no real data. Run Tier 2 against `https://bugfinder-creed.vercel.app/lab` on the verified deployment host to prove confirmed-vs-clean end-to-end.
- **Honest limits**: GET only, no authentication, no JavaScript execution, no Nuclei templates in the hosted engine — curated Nuclei ships in the self-hosted runner (slice 8), because a hosted free-tier scanner must stay inside verified-host scope and strict budgets. Clean means no findings from these checks, never "secure".

## ML triage (slice 5) — measured, with the limits stated
Findings in Tier 1 and Tier 2 reports carry `triage: { probability, modelVersion, mode }` and an "ML triage: N% likely true positive" chip. The contract is hard: the model **only reorders findings within a confidence class** (active mode) — it never creates, deletes, severity-changes, confidence-changes or promotes a finding, and that invariant is unit-tested. If it had not beaten the baseline it would ship in shadow mode (probability shown, ordering unchanged); the decision rule was fixed before training.
- **Model**: logistic regression implemented from scratch (gradient descent, L2, train-split standardisation; `lib/ml/model.js`), plus a from-scratch 1-hidden-layer MLP (backprop) trained on the same split as a DL comparison. No ML libraries. Evidence-shape features only (severity/confidence, evidence strength, corroboration, baseline similarity, context risk, public-by-design, mitigation signal, …) — deliberately no checkId one-hot. Live findings derive the same signals from checkId + evidence text (`lib/ml/features.js`).
- **Dataset** (`lib/ml/dataset.js`): 768 instances across 16 paired vulnerable/fixed fixture families (XSS reflection, SQLi error/boolean, open redirect, exposed .env/.git, CSP, secrets, cookies, CORS, TLS, library CVE, headers, DNS, dir-listing), labels **by construction**, 130 hard negatives (escaped reflections, public client keys, soft-404 look-alikes, literal-treatment boolean diffs, backports, nonce-ignored 'unsafe-inline'), plus built-in label noise for irreducible ambiguity. **This is synthetic fixture data, not field data** — metrics measure ranking on unseen fixture families, not real-world accuracy.
- **Evaluation**: family-held-out split (11 families train / 5 test, whole templates held out — no random-row leakage), nothing tuned on test. Held-out: logistic regression AUC 0.955, precision@20 1.00, F1 0.944, Brier 0.059 vs deterministic confidence→severity baseline AUC 0.798, precision@20 0.80, F1 0.750, Brier 0.231; MLP AUC 0.957 (comparison only — LR was pre-registered primary and ships). Mode: **active**. Worst false positives/negatives with families are published on the model card at `/models`.
- **Reproduce**: `npm run train:triage` regenerates `lib/ml/weights.json` + `lib/ml/metrics.json` deterministically (fixed seed, dataset SHA-256 recorded). Missing/corrupt weights degrade to the pre-slice-5 deterministic ordering with no triage field.

## Run locally
```bash
npm install
npm test        # 64 unit tests: SSRF policy, header/CSP/cookie/CORS rules, context-aware secrets, fingerprinting, surface extraction, inventories, re-scan diff, SARIF, scan-id validation, scope gate, verification token/expiry/host rules, Tier 2 canary/SQLi/redirect/exposed-file decisions, crawl filtering, budget + scope-deny short-circuit with mock fetcher, ML dataset determinism/balance/family-split disjointness, from-scratch LR+MLP learning, metrics on known values, triage contract (never create/delete/severity-change, within-class ordering, shadow mode, graceful no-weights)
npm run train:triage   # retrain ML triage + regenerate lib/ml/weights.json & metrics.json (deterministic)
npm run build && npm start
```
Note: the scanner correctly refuses hosts resolving to private/reserved ranges — in sandboxes with fake-IP DNS (198.18.0.0/15) live scans will be blocked by policy.

## Roadmap
1. ✅ Tier 1 passive engine + deep routes + exports (JSON/Markdown)
2. ✅ Neon persistence (private-by-link), re-scan diff, SARIF export
3. ✅ Ownership verification (DNS TXT / well-known file) + scope engine (Turnstile/OAuth still pending)
4. ✅ Tier 2 active checks for verified targets (crawl, XSS canary, SQLi differential, open redirect, exposed files, lab fixtures; curated Nuclei deferred to self-hosted runner, slice 8)
5. ✅ ML triage (logistic regression + MLP comparison, from scratch) — fixture-family dataset, family-held-out eval vs deterministic baseline, active only because it beat baseline AUC + precision@20; model card with failures at `/models`
6. Policy-gated agent planner vs deterministic baseline + prompt-injection suite
7. Grounded GenAI bounty report (Confirmed findings only), public `/eval` lab benchmark
8. Self-hosted runner for bug-bounty-authorized testing

## Ethics
Only test systems you own or are authorized to test. A clean report means "no findings from these checks", never "this site is secure". Non-commercial portfolio project. Data: OSV (per-source licences), CISA KEV (CC0), EPSS by FIRST.org, Cloudflare DoH, RDAP, crt.sh, Cert Spotter by SSLMate (fallback).
