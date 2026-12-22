# ⚔ BugFinder Creed

**Paste a URL → evidence-backed passive security assessment. No demo score.**

▶ **Live:** https://bugfinder-creed.vercel.app/

BugFinder Creed is an evidence-first bug-bounty-style assessment engine. Slice 1 (live) is Tier 1: a bounded passive scan of any public URL. Active checks (Tier 2) will require ownership verification; Tier 3 techniques (brute force, DoS, RCE exploitation, DB dumping, account bypass) are never implemented.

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

Known slice-1 limits: scans run synchronously in the API route; reports persist only in the visitor's browser; DNS is resolve-validated but not yet IP-pinned (narrow rebinding TOCTOU window — pinning lands with the isolated worker); no AI in this slice by design.

## Run locally
```bash
npm install
npm test        # 22 unit tests: SSRF policy, header/CSP/cookie/CORS rules, context-aware secrets, fingerprinting, surface extraction, inventories
npm run build && npm start
```
Note: the scanner correctly refuses hosts resolving to private/reserved ranges — in sandboxes with fake-IP DNS (198.18.0.0/15) live scans will be blocked by policy.

## Roadmap
1. ✅ Tier 1 passive engine + deep routes + exports (JSON/Markdown)
2. Neon persistence, finding fingerprints, re-scan diff, SARIF
3. Ownership verification (DNS TXT / well-known file), scope engine, Turnstile, OAuth
4. Tier 2 active checks for verified targets (XSS canary, SQLi differential, exposed files, curated Nuclei subset)
5. ML triage + DL response classifier — only if they beat rules baselines on held-out labelled data
6. Policy-gated agent planner vs deterministic baseline + prompt-injection suite
7. Grounded GenAI bounty report (Confirmed findings only), public `/eval` lab benchmark
8. Self-hosted runner for bug-bounty-authorized testing

## Ethics
Only test systems you own or are authorized to test. A clean report means "no findings from these checks", never "this site is secure". Non-commercial portfolio project. Data: OSV (per-source licences), CISA KEV (CC0), EPSS by FIRST.org, Cloudflare DoH, RDAP, crt.sh, Cert Spotter by SSLMate (fallback).
