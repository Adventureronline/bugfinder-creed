# BugFinder Creed — 5-minute demo script

Live: https://bugfinder-creed.vercel.app/
Repo: https://github.com/Adventureronline/bugfinder-creed

Rule for the whole demo: only scan sites you own or public passive
Tier 1 targets. Never point Tier 2 at a third-party site — the product
itself refuses, which is part of the demo.

## 0:00–0:45 — The problem and the promise

Open https://bugfinder-creed.vercel.app/

Say: "Most scanners give you a score or a wall of unproven alerts. This
one gives evidence: every finding carries redacted proof, a confidence
derived by code — Confirmed, Probable, Candidate, Informational — plus
what it could not check. No aggregate score, and clean never means
secure."

Point at: the URL box, tier explanation, links to `/eval`, `/models`,
`/method`, `/lab`.

## 0:45–2:00 — Tier 1 passive scan of a real site

1. Paste `https://example.com` and run the scan (or any site you own).
2. On the report, walk top-down: provenance (ruleset, requests used vs
   budget), target profile (TLS, DNS, headers, cookies), findings with
   evidence + CWE + CVSS + ML triage chip, attack surface, coverage and
   clean checks.
3. Open the findings and surface sub-pages from the report navigation.
4. Show an export: JSON / Markdown / SARIF download.

Talking points: bounded budget (≤20 target requests), SSRF-hardened
egress, live data (DoH, RDAP, CT logs, OSV/KEV/EPSS) that degrades to
"unavailable" instead of fabricating, private-by-unguessable-link
persistence, re-scan diff.

## 2:00–3:15 — Tier 2 active checks, safely gated

1. Open https://bugfinder-creed.vercel.app/tier2
2. First show the refusal: enter a host you do not own (e.g.
   `https://youtube.com`) — scope gate denies with reasons, zero
   requests sent. Say: "In-scope is not scanner-allowed; hosted active
   checks run only on ownership-verified hosts."
3. Then run Tier 2 against the built-in lab:
   `https://bugfinder-creed.vercel.app/lab` (the deployment host is
   self-verified). Expected: confirmed reflected-XSS canary, probable
   SQLi differential, confirmed open redirect, confirmed exposed
   `/lab/.env` fixture; fixed twins clean.
4. Show the report artefacts: scope snapshot, policy decision log,
   planner decision trace, replay corpus, coverage ledger with blind
   spots, exploit chains, OWASP coverage accounting.

Talking points: ≤120 requests, per-request scope re-check including
redirect hops, canary/differential proof only — no extraction, no brute
force, no exploitation. Lab twins: every check family has a vulnerable
and a fixed fixture at `/lab`.

## 3:15–4:15 — Proof, not claims: /eval and /models

Open https://bugfinder-creed.vercel.app/eval

Walk the numbers, with their limits:
- Head-to-head on local OWASP Juice Shop: Creed TP2/FN6/FP0 in
  23 requests / ~1s; nuclei (exposures subset, ~720 templates)
  TP2/FN6/FP0 in 1,582 requests / 197s; ZAP not-run (sandbox blocked its
  Java HTTP client — recorded, not hidden). Behaviour evidence, n=8+2,
  not a ranking.
- Fixture benchmark: 24 vulnerable/fixed pairs, TP24/FP0/TN24/FN0.
- 20-site false-positive hunt: 183 findings hand-adjudicated
  (159 TP / 16 FP / 7 candidate / 1 unclear); 3 FP bugs found and fixed.
- SSRF/scope adversarial suite 119/119, 0 bypasses; prompt-injection
  suite 14/14 traces identical; report validator 8/8 fake claims dropped.

Open https://bugfinder-creed.vercel.app/models

- ML triage from scratch (logistic regression, MLP comparison):
  family-held-out AUC 0.955, precision@20 1.00 vs baseline 0.798 / 0.80.
  Fixture-labelled data, disclosed. The model only reorders within a
  confidence class — it cannot create, delete or promote a finding.
- Agent planner vs baseline on 48 simulated worlds: 248 vs 239 findings,
  3,344 vs 3,534 requests, 0 scope violations, 2 early-stop misses
  published.

## 4:15–5:00 — Platform and close

Show one of: `/developers` (API keys, v1 API, OpenAPI), `/monitor`
(subdomain snapshots + diff alerts), `/workspaces` (role tokens), or the
runner dry-run in a terminal:

```bash
git clone https://github.com/Adventureronline/bugfinder-creed
cd bugfinder-creed && npm install
npm run runner -- --program programs/lab-local.json \
  --target https://bugfinder-creed.vercel.app/lab   # dry-run, 0 requests
npm test   # 199 tests
```

Close: "Deterministic evidence engine, measured ML and agent layers with
hard guardrails, scope as an executable policy, and every miss published.
That is the product."

## If the live site is slow or down

- Re-run the Tier 1 scan once; free-tier cold starts happen. While
  waiting, narrate `/eval` numbers from this script — they are committed
  in `lib/head-to-head.json`, `lib/eval-metrics.json`,
  `lib/benchmark-metrics.json`, `lib/fp-hunt.json`,
  `lib/planner-metrics.json`, `lib/ml/metrics.json`.
- Local fallback: `npm install && npm run build && npm start`, then demo
  at `http://localhost:3000` (Tier 1 scans of public URLs still need
  outbound network; the lab and eval pages work locally).
- Terminal fallback: `npm test` (199 tests), `npm run eval`,
  `npm run eval:planner`, runner dry-run above — all deterministic and
  offline-safe except the runner dry-run plan (zero target requests).
- Never fake a result: if a scan fails, say so and show the coverage /
  error state — honest failure is part of the product story.
