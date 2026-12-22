# BugFinder Creed — Architecture

Evidence-first web security assessment: paste a URL, get findings with
redacted evidence, code-derived confidence, coverage gaps and clean checks.
No aggregate score. Live: https://bugfinder-creed.vercel.app/

Stack: Next.js (App Router, plain JavaScript) on Vercel, Neon Postgres
(optional persistence), Node 20+. Free-tier infrastructure throughout.
ML (logistic regression + MLP) and the agent planner are implemented from
scratch in-repo — no ML libraries, no LLM in the detection path.

## System overview

```mermaid
flowchart TD
    U[User / API client / CI] --> UI[Next.js UI + API routes]
    UI --> T1[Tier 1 passive engine<br/>any public URL, ≤20 requests]
    UI --> GATE{Ownership verified<br/>exact host?}
    GATE -- no --> DENY[403 with reasons<br/>zero requests sent]
    GATE -- yes --> T2[Tier 2 active engine<br/>≤120 requests, scope re-checked per request]
    RUN[Self-hosted runner<br/>program scope file + attestation] --> T2
    T1 --> EGRESS[SSRF-hardened egress choke-point]
    T2 --> EGRESS
    EGRESS --> TARGET[Target site]
    T1 --> EXT[Live data: DoH, RDAP, CT logs,<br/>OSV, CISA KEV, FIRST EPSS]
    T1 --> REP[Report: findings + evidence +<br/>coverage ledger + chains + OWASP accounting]
    T2 --> REP
    REP --> ML[ML triage<br/>reorders within confidence class only]
    REP --> GEN[Grounded report generator<br/>every sentence cited, validator-enforced]
    REP --> DB[(Neon Postgres<br/>private-by-unguessable-link)]
    REP --> EXP[Exports: JSON / Markdown / SARIF /<br/>bounty drafts, never auto-submitted]
    REP --> MON[Monitoring + subdomain snapshots<br/>diff alerts via webhook]
```

## Tier 2 pipeline

```mermaid
flowchart LR
    A[Scope snapshot<br/>immutable, hashed] --> B[Bounded crawl<br/>same exact host]
    B --> C[Candidate check-instances<br/>per param / path / endpoint]
    C --> D{Planner<br/>agent or baseline}
    D --> E[Scope filter<br/>decideScope per proposal]
    E --> F[Execute one check<br/>canary / differential]
    F --> G[Evidence → confidence<br/>derived by code]
    G --> D
    D --> H[Report + decision trace +<br/>replay corpus + coverage ledger]
```

Check families (all opt-in beyond the core set, each with vulnerable/fixed
lab twins under `/lab`): reflected/stored/DOM XSS, SQLi differential, open
redirect, exposed files, IDOR + authorization matrix, GraphQL
introspection/deep, CORS deep-probe, auth-flow + session checks, workflow
skip/replay/tamper, race conditions, upload/SSTI/XXE canaries, cache
poisoning, WebSocket origin/auth, API fuzzing, blind-SSRF canary, and the
Phase 7B audit families (traversal, NoSQL/command/LDAP/XPath differentials,
host-header, cache deception, OAuth/OIDC, reset-token, mass assignment,
prototype pollution, HPP, deserialization format, SRI, clickjacking,
sensitive-endpoint rate limit).

## Scope policy — the planner proposes, policy decides

```mermaid
flowchart TD
    P[Planner / user proposes a check] --> S{decideScope}
    S -->|exact verified host, http/https,<br/>ports 80/443, budget left| ALLOW[Allow — request sent<br/>through egress choke-point]
    S -->|unverified, sensitive TLD,<br/>private/reserved IP, denylisted path,<br/>embedded credentials| DENY[Deny — logged with reason,<br/>zero requests]
    ALLOW --> R{Redirect hop}
    R --> S
```

- Hosted Tier 2: ownership verification only (DNS TXT or
  `/.well-known/bugfinder-creed.txt`, token stored hash-only, exact host,
  30-day expiry, revocable).
- Self-hosted runner: program scope file, `automationAllowed` must be
  exactly `true` (`false`/`"unknown"` refuse — in-scope ≠ scanner-allowed),
  named attestation, dry-run by default, dual confirmation flags for a
  real run.
- Every Tier 2 report embeds an immutable scope snapshot (host,
  exclusions, categories, budget, auth method, policy version) and a
  policy decision log (allow/deny per check, with reasons).
- Tier 3 techniques — brute force, DoS, RCE exploitation, database
  dumping, account bypass — are absent from the codebase, not flag-hidden.
- SSRF suite: 119/119 adversarial cases passed, 0 bypasses
  (`lib/eval-metrics.json`).

## ML / agent guardrails

```mermaid
flowchart TD
    F[Deterministic findings<br/>evidence + confidence from code] --> ML[ML triage probability]
    ML --> O[Reorder WITHIN confidence class only]
    O -. never .-> X[Create / delete / severity-change /<br/>promote a finding]
    C[Check candidates] --> AG[Agent planner<br/>expected value per request,<br/>structured signals only, no LLM]
    AG --> POL[Deterministic scope policy]
    POL --> EX[Execution]
    PAGE[Target page content] -. never read by planner .-> AG
```

- ML triage: logistic regression from scratch; 768 fixture-labelled
  instances, 16 families, family-held-out split (528 train / 240 test).
  Held-out AUC 0.955, precision@20 1.00 vs deterministic baseline
  AUC 0.798, precision@20 0.80. Fixture data, disclosed — not field
  accuracy. Model card: `/models`.
- Agent planner: 48 seeded simulated worlds, 252 planted vulnerabilities.
  Agent 248 findings / 3,344 requests vs baseline 239 / 3,534; mean
  requests to first confirmed 21.9 vs 25.9; 0 scope violations; early-stop
  missed 2 findings (published). 14/14 prompt-injection cases produced
  traces identical to the clean twin.
- Grounded reporting: every factual sentence cites a finding ID or a
  coverage/method tag; a validator drops uncited claims, unknown
  citations, invented numbers/CVEs/hosts (8/8 adversarial cases dropped).
  Optional LLM rewrite is env-gated, validator-checked, template fallback.
- Adjudication loop: confirm/reject/downgrade labels are stored for a
  gated retrain comparison (no retrain claim below n=20 labels).

## Data and privacy

- Reports persist private-by-unguessable-link (24-hex IDs, no listing
  endpoint); only redacted report JSON is stored, capped at 512 KB.
- Credentials/test-account secrets are memory-only per run, never
  persisted, logged, audited or reported (canary-tested).
- Replay corpus stores method/path/parameter names/status/body hash —
  never values, bodies or cookies.
- Bounty exports are drafts for human review; nothing is auto-submitted.
