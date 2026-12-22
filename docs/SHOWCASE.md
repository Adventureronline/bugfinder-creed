# BugFinder Creed — one-page project summary

**Live:** https://bugfinder-creed.vercel.app/ ·
**Code:** https://github.com/Adventureronline/bugfinder-creed ·
**Proof:** https://bugfinder-creed.vercel.app/eval ·
**Model card:** https://bugfinder-creed.vercel.app/models

## Problem

Web security scanners tend to produce either an unexplained score or a
wall of unproven alerts, and pointing an active scanner at a site you do
not own is legally and ethically fraught — many bug-bounty programs ban
automated scanning even for in-scope assets. BugFinder Creed is an
evidence-first assessment platform built around that constraint: passive
recon for any public URL, active proof checks only behind ownership
verification or a self-hosted runner with explicit program authorization,
and every claim tied to redacted evidence with a code-derived confidence
(Confirmed / Probable / Candidate / Informational). No aggregate score;
clean means "no findings from these checks", never "secure".

## What was built

- **Tier 1 passive engine** (any URL, ≤20 requests): headers/CSP quality,
  cookies, CORS, TLS, DNS/SPF/DMARC/DKIM/CAA, tech fingerprinting, JS
  bundle + source-map analysis, context-aware secret patterns, CT
  subdomains + DNS-only takeover candidates, WAF/CDN detection, DOM-XSS
  static tracing, SRI, JWT analyzer, OSV/KEV/EPSS prioritisation.
- **Tier 2 active engine** (verified host / authorized runner, ≤120
  requests, scope re-checked per request and redirect hop): crawl,
  XSS (reflected/stored/DOM/headless execution proof in runner), SQLi
  differential, IDOR + authorization matrix, GraphQL deep, auth-flow,
  workflow skip/replay/tamper, race conditions, upload/SSTI/XXE canaries,
  cache poisoning, WebSocket, API fuzzing, blind-SSRF canary, plus
  traversal, NoSQL/command/LDAP/XPath, host-header, OAuth/OIDC,
  mass-assignment, prototype-pollution and related audit families. Every
  family ships vulnerable/fixed lab twins.
- **AI/ML/agent layer with guardrails:** ML triage implemented from
  scratch (logistic regression + MLP comparison) that only reorders
  findings within a confidence class; an adaptive agent planner
  (expected-value scoring + bandit updates, structured signals only, no
  LLM) whose every proposal passes a deterministic scope policy; a
  grounded report generator whose validator drops any uncited or
  invented claim; exploit-chain discovery over cited findings;
  schema-aware semantic test generation; an adjudication feedback loop
  with a gated retrain comparison.
- **Platform:** persisted private-by-link reports, re-scan diff, SARIF,
  CVSS 3.1, bounty-export drafts (never auto-submitted), monitoring with
  subdomain snapshots and diff alerts, developer API + keys, batch mode,
  GitHub Action, CLI, self-hosted runner, team workspaces, fix-
  verification lifecycle, coverage ledger and OWASP coverage accounting.

## Proof (measured, limits published)

| Measurement | Result | Limit |
|---|---|---|
| Unit tests | 199 passing | — |
| ML triage, family-held-out | AUC 0.955, P@20 1.00 (baseline 0.798 / 0.80) | 768 fixture-labelled instances, not field data |
| Agent planner vs baseline | 248 vs 239 findings, 3,344 vs 3,534 requests, 0 scope violations | 48 simulated worlds; 2 early-stop misses published |
| Head-to-head, local Juice Shop | Creed TP2/FN6/FP0, 23 requests, ~1s; nuclei subset TP2/FN6/FP0, 1,582 requests, 197s; ZAP not-run (sandbox) | n=8+2, one run, behaviour evidence not a ranking |
| Fixture benchmark | 24 pairs, TP24/FP0/TN24/FN0 | labelled by construction |
| False-positive hunt | 20 sites, 183 findings: 159 TP / 16 FP / 7 candidate / 1 unclear; 3 FP bugs fixed | single scan per site, author-adjudicated |
| Safety suites | SSRF/scope 119/119, prompt-injection 14/14, report validator 8/8 | local fixtures |

## Tech

Next.js (App Router, plain JavaScript), React, Neon Postgres, Vercel —
free-tier throughout. From-scratch ML (gradient descent, backprop) and
agent planner; no ML libraries. Deterministic evidence engine; optional
LLM report rewrite is env-gated and validator-checked with template
fallback. SSRF-hardened egress choke-point; credentials memory-only and
canary-tested absent from all outputs.

## Role relevance (AI + security)

This project sits exactly at the AI-security intersection: applying ML
and agent planning to a security workflow while proving — with held-out
evaluation, scope-policy enforcement, prompt-injection resistance and a
claim validator — that the AI layer cannot invent findings, escape
authorization scope, or hide its misses. Relevant to AI/software
engineering and cybersecurity roles alike: full-stack product engineering,
applied ML evaluation, agent design under policy constraints, and
offensive-security domain knowledge with defensive guardrails.

---

## LinkedIn post draft (not posted — for approval)

I built BugFinder Creed: paste a URL, get an evidence-backed security
assessment — no demo score.

What it does:
• Tier 1 passive recon for any public URL (headers, TLS, DNS, JS bundles,
  secrets, subdomains, fingerprinting)
• Tier 2 active proof checks only on ownership-verified hosts — XSS,
  SQLi, IDOR, GraphQL, workflow, race-condition and 30+ more check
  families, each with vulnerable/fixed lab twins
• ML triage from scratch (family-held-out AUC 0.955) that can only
  reorder findings, never invent them
• An agent planner that beat the deterministic baseline with 0 scope
  violations — every proposal still passes a deterministic policy gate
• A grounded report generator whose validator drops uncited claims

Proof, with misses published: head-to-head vs nuclei on local Juice Shop
(same true positives, 23 vs 1,582 requests), a 20-site false-positive
hunt, 199 tests, public /eval page.

Live: https://bugfinder-creed.vercel.app/
Code: https://github.com/Adventureronline/bugfinder-creed

Open to remote roles and relocation abroad in AI / software engineering
and cybersecurity.

#CyberSecurity #AI #MachineLearning #BugBounty #WebSecurity

---

## Resume bullet variants

**AI / software engineering track**
- Built and deployed BugFinder Creed, an evidence-first web security
  platform (Next.js, Neon Postgres, Vercel): passive + scope-gated active
  scanning, developer API, CLI, GitHub Action, monitoring and team
  workspaces; 199 unit tests, live public deployment.
- Implemented ML triage from scratch (logistic regression + MLP,
  family-held-out AUC 0.955, precision@20 1.00 vs 0.80 baseline) with a
  hard contract that the model only reorders findings within a confidence
  class; published model card with failures.
- Designed an adaptive agent planner (expected-value + bandit updates)
  that outperformed the deterministic baseline (248 vs 239 findings,
  fewer requests, 0 scope violations across 48 simulated worlds) under a
  deterministic policy gate; 14/14 prompt-injection cases neutralised.

**Cybersecurity track**
- Built a scope-aware vulnerability assessment engine: SSRF-hardened
  egress (119/119 adversarial cases, 0 bypasses), ownership-verified
  active checks, and a self-hosted runner that refuses unless a program
  explicitly allows automation — in-scope ≠ scanner-allowed.
- Implemented 30+ check families (XSS, SQLi, IDOR/authz matrix, GraphQL,
  workflow, race, cache poisoning, OAuth/OIDC, upload/SSTI/XXE canaries)
  with vulnerable/fixed lab twins; fixture benchmark TP24/FP0/TN24/FN0.
- Ran a 20-site false-positive hunt (183 findings hand-adjudicated, 3 FP
  bugs fixed) and a head-to-head benchmark vs nuclei on OWASP Juice Shop
  (equal TP, 23 vs 1,582 requests), publishing misses on a public eval
  page.

**One-line variant**
- BugFinder Creed — live evidence-first security scanner with measured
  ML triage (AUC 0.955 held-out), policy-gated agent planner, and public
  benchmark/FP-hunt results; Next.js + Postgres, 199 tests.
