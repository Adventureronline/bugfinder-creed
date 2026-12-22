// Tier-1 passive scan orchestration (slice 1).
// Target requests: primary fetch (+redirects), one CORS Origin probe,
// /.well-known/security.txt. Everything else is third-party public data
// (DoH, RDAP, CT logs, OSV, KEV, EPSS) — no exposed-file probing (Tier 2).
import tls from "node:tls";
import { createHash, randomBytes } from "node:crypto";
import { validateTargetUrl, resolveAndValidate, registrableDomain, USER_AGENT, BUDGET } from "./policy.js";
import * as C from "./checks.js";
import * as R from "./recon.js";
import { applyTriage, triageNote } from "./triage.js";
import { domXssFindings } from "./dom-xss.js";
import { discoverChains } from "./chain-discovery.js";
import { buildOwaspCoverage } from "./owasp-coverage.js";

// Read at most BUDGET.maxBodyBytes from the wire. The previous
// arrayBuffer()-then-truncate approach downloaded the entire body first,
// so a hostile/slow target could blow the serverless memory/time budget
// before the cap ever applied.
export async function readBodyCapped(res, cap = BUDGET.maxBodyBytes) {
  if (!res.body) return { buf: Buffer.alloc(0), truncated: false };
  const reader = res.body.getReader();
  const chunks = []; let total = 0; let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (total + value.length > cap) {
      chunks.push(value.subarray(0, cap - total)); total = cap; truncated = true;
      try { await reader.cancel(); } catch {}
      break;
    }
    chunks.push(value); total += value.length;
  }
  return { buf: Buffer.concat(chunks.map((c) => Buffer.from(c))), truncated };
}

async function fetchWithPolicy(startUrl, counter, extraHeaders = {}, opts = {}) {
  let url = startUrl;
  const chain = [];
  for (let hop = 0; hop <= BUDGET.maxRedirects; hop++) {
    const v = validateTargetUrl(url.toString());
    if (!v.ok) throw new Error(`Blocked by policy: ${v.error}`);
    // Phase 2A bundle/source-map fetches are same-host only: a redirect
    // off the scanned host is refused, never followed.
    if (opts.sameHost && v.host !== opts.sameHost) throw new Error(`Blocked by policy: redirect left scanned host (${v.host}).`);
    if (counter.n >= BUDGET.maxTargetRequests) throw new Error("Target request budget exhausted.");
    await resolveAndValidate(v.host);
    counter.n++;
    const res = await fetch(url, {
      method: opts.method || "GET", redirect: "manual",
      headers: { "user-agent": USER_AGENT, accept: "text/html,application/xhtml+xml,*/*;q=0.8", ...extraHeaders },
      signal: AbortSignal.timeout(BUDGET.timeoutMs),
    });
    chain.push({ url: url.toString(), status: res.status });
    if ([301, 302, 303, 307, 308].includes(res.status) && res.headers.get("location")) {
      url = new URL(res.headers.get("location"), url);
      try { await res.body?.cancel(); } catch {}
      continue;
    }
    const { buf, truncated } = opts.method === "HEAD" ? { buf: Buffer.alloc(0), truncated: false } : await readBodyCapped(res, opts.bodyCap);
    const body = buf.toString("utf8");
    return { res, url, chain, body, truncated, bodyHash: createHash("sha256").update(buf).digest("hex") };
  }
  throw new Error("Too many redirects.");
}

async function jsonOrNull(url, ms = 8000, opts = {}) {
  try {
    const r = await fetch(url, { ...opts, signal: AbortSignal.timeout(ms), headers: { "user-agent": USER_AGENT, accept: "application/json", ...(opts.headers || {}) } });
    if (!r.ok) return null;
    return await r.json();
  } catch { return null; }
}

async function dohDetailed(name, type) {
  const data = await jsonOrNull(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, 6000, { headers: { accept: "application/dns-json" } });
  if (!data) return null;
  return { status: data.Status, answers: (data.Answer || []).map((a) => a.data.replace(/"\s+"/g, "").replace(/^"|"$/g, "")) };
}
async function doh(name, type) {
  const data = await jsonOrNull(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, 6000, { headers: { accept: "application/dns-json" } });
  if (!data) return null;
  // TXT answers arrive as quoted character-strings, sometimes several in one
  // record ("part1" "part2"); join them back into the served value.
  return (data.Answer || []).map((a) => a.data.replace(/"\s+"/g, "").replace(/^"|"$/g, ""));
}

// Certificate Transparency subdomains with an honest fallback chain.
// Primary: crt.sh (free, no key, but large domains time out).
// Fallback: SSLMate Cert Spotter CT Search API — unauthenticated use is
// rate-limited to a small number of queries (official docs: limited
// unauthenticated queries; free account raises limits), returns unexpired
// certs only, first page only here. Either source degrading is reported in
// coverage; nothing is fabricated.
// Subdomains only: the apex/registrable domain itself is not a subdomain
// and must not inflate the list or count.
export function ctSubdomainNames(names, domain) {
  return [...new Set((names || [])
    .map((x) => String(x).trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, ""))
    .filter((x) => x !== domain && x.endsWith(`.${domain}`)))].sort();
}
async function fetchCtSubdomains(domain) {
  const crt = await jsonOrNull(`https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`, 12000);
  if (Array.isArray(crt) && crt.length) {
    const all = ctSubdomainNames(crt.flatMap((c) => (c.name_value || "").split("\n")), domain);
    return { subdomains: all.slice(0, 200), total: all.length, source: "crt.sh", truncated: all.length > 200, partial: all.length > 200 };
  }
  const spotter = await jsonOrNull(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`, 10000);
  if (Array.isArray(spotter) && spotter.length) {
    const all = ctSubdomainNames(spotter.flatMap((c) => c.dns_names || []), domain);
    // First page only: always partial, however few names came back — the
    // count must never read as a complete enumeration.
    return { subdomains: all.slice(0, 200), total: all.length, source: "Cert Spotter (SSLMate, unauthenticated first page, unexpired certs only)", truncated: all.length > 200, partial: true };
  }
  return { subdomains: [], total: 0, source: null, truncated: false, partial: false };
}

function tlsInfo(host) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port: 443, servername: host, timeout: 8000, rejectUnauthorized: false }, () => {
      const cert = socket.getPeerCertificate();
      const allSans = cert.subjectaltname
        ? cert.subjectaltname.split(",").map((x) => x.trim().replace(/^(?:DNS|IP Address):/i, "")).filter(Boolean)
        : [];
      const orderedSans = C.orderTlsSans(allSans, host);
      const info = {
        protocol: socket.getProtocol(),
        // Plain-language name for socket.authorized; "authorized: true"
        // alone told readers nothing.
        certificateChainVerified: socket.authorized,
        authorized: socket.authorized,
        authorizationError: socket.authorizationError || null,
        issuer: cert.issuer?.O || cert.issuer?.CN || null,
        subject: cert.subject?.CN || null,
        validFrom: cert.valid_from || null, validTo: cert.valid_to || null,
        daysToExpiry: cert.valid_to ? Math.floor((new Date(cert.valid_to) - Date.now()) / 86400000) : null,
        sanCount: allSans.length,
        // SANs covering the scanned host first, then the rest; UI labels
        // "showing X of Y" so the partial list is never read as complete.
        sans: orderedSans.slice(0, 20),
        sanMatchesHost: C.sanMatchesHost(allSans, host),
        fingerprint256: cert.fingerprint256 || null,
      };
      socket.end(); resolve(info);
    });
    socket.on("error", () => resolve(null));
    socket.on("timeout", () => { socket.destroy(); resolve(null); });
  });
}

async function enrichVulns(libs) {
  // OSV match (Candidate) -> KEV flag + EPSS probability (prioritisation only).
  const out = [];
  if (!libs.length) return out;
  const osv = await jsonOrNull("https://api.osv.dev/v1/querybatch", 10000, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ queries: libs.map((l) => ({ package: { name: l.package, ecosystem: l.ecosystem }, version: l.version })) }),
  });
  const cveIds = new Set();
  libs.forEach((lib, i) => {
    const vulns = osv?.results?.[i]?.vulns || [];
    for (const v of vulns) {
      const cves = (v.aliases || []).filter((a) => a.startsWith("CVE-"));
      cves.forEach((c) => cveIds.add(c));
      out.push({ library: lib, osvId: v.id, cves, summary: (v.summary || "").slice(0, 200) });
    }
  });
  if (cveIds.size) {
    const [kev, epss] = await Promise.all([
      jsonOrNull("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 12000),
      jsonOrNull(`https://api.first.org/data/v1/epss?cve=${[...cveIds].slice(0, 50).join(",")}`, 8000),
    ]);
    const kevSet = new Set((kev?.vulnerabilities || []).map((v) => v.cveID));
    const epssMap = new Map((epss?.data || []).map((d) => [d.cve, { epss: Number(d.epss), percentile: Number(d.percentile) }]));
    for (const o of out) {
      o.kev = o.cves.some((c) => kevSet.has(c));
      o.epss = o.cves.map((c) => epssMap.get(c)).filter(Boolean).sort((a, b) => b.epss - a.epss)[0] || null;
    }
  }
  return out;
}

export async function runTier1Scan(rawUrl) {
  const started = Date.now();
  C.resetSeq();
  const v = validateTargetUrl(rawUrl);
  if (!v.ok) throw Object.assign(new Error(v.error), { status: 400 });
  const counter = { n: 0 };
  const domain = registrableDomain(v.host);

  const main = await fetchWithPolicy(v.url, counter);
  const finalUrl = main.url.toString();
  const isHttps = main.url.protocol === "https:";
  const findings = [], negatives = [], coverage = [], sources = [];
  const merge = (r) => { findings.push(...r.findings); negatives.push(...r.negatives); };

  merge(C.checkHeaders(main.res.headers, finalUrl, isHttps));
  const setCookies = typeof main.res.headers.getSetCookie === "function" ? main.res.headers.getSetCookie() : [];
  merge(C.checkCookies(setCookies, finalUrl, isHttps));
  merge(C.checkSecrets(main.body, finalUrl));
  merge(C.checkMixedContent(main.body, finalUrl, isHttps));
  merge(C.checkSri(main.body, finalUrl)); // Phase 7B Tier 1 SRI absence
  if (!isHttps) findings.push(C.finding({ checkId: "transport.http", title: "Site served over plaintext HTTP", cwe: "CWE-319", severity: "medium", confidence: "confirmed", url: finalUrl, evidence: `Final URL after redirects is ${finalUrl}`, impact: "Traffic can be read/modified in transit.", remediation: "Serve over HTTPS and redirect HTTP to HTTPS.", references: [] }));
  else negatives.push("Served over HTTPS");

  // One CORS probe + security.txt (both Tier 1), in parallel: run
  // sequentially they could add ~20s of timeouts before enrichment even
  // starts, pushing a slow target past the serverless duration limit.
  const [corsRes, stRes] = await Promise.allSettled([
    fetchWithPolicy(main.url, counter, { origin: "https://bugfinder-creed-probe.example" }),
    fetchWithPolicy(new URL("/.well-known/security.txt", main.url), counter),
  ]);
  if (corsRes.status === "fulfilled") merge(C.checkCors(corsRes.value.res.headers, finalUrl));
  else coverage.push("CORS probe request failed; CORS not assessed.");
  let securityTxt = null;
  if (stRes.status === "fulfilled" && stRes.value.res.status === 200)
    securityTxt = C.parseSecurityTxt(stRes.value.body);
  if (!securityTxt) findings.push(C.finding({ checkId: "disclosure.securitytxt.missing", title: "No security.txt disclosure contact", cwe: "CWE-1059", severity: "info", confidence: "informational", url: finalUrl, evidence: "/.well-known/security.txt not found or has no Contact field.", impact: "Researchers have no published channel to report issues.", remediation: "Publish /.well-known/security.txt (RFC 9116).", references: ["https://www.rfc-editor.org/rfc/rfc9116"] }));
  else negatives.push(`security.txt present (Contact: ${securityTxt.contact.join(", ")}${securityTxt.expires ? ` · Expires: ${securityTxt.expires}` : ""})`);

  const tech = C.fingerprint(main.res.headers, main.body);
  const libs = C.detectJsLibraries(main.body);
  const surface = C.extractSurface(main.body, finalUrl);

  // ---- Phase 2A: deeper Tier-1 recon (ruleset tier1-0.3.0) ----
  // WAF/CDN fingerprint from headers/cookies already in hand (0 requests).
  const headerObj = Object.fromEntries([...main.res.headers.entries()]);
  const waf = R.detectWaf(headerObj, setCookies.map((c) => c.split("=")[0].trim()));
  if (waf.length) coverage.push(`CDN/WAF detected (${waf.map((w) => w.name).join(", ")}): edge filtering may block or alter Tier 2 canaries and some passive probes; absence of a finding behind a WAF is weaker evidence.`);

  // JS bundle deep-dive: up to 5 SAME-HOST scripts (no script fetching
  // existed before 2A, so no CDN hosts are fetched), 512 KB streamed cap
  // each, through the same policy choke-point; off-host redirects refused.
  const scriptUrls = [...new Set(surface.scripts
    .map((src) => { try { return new URL(src, finalUrl); } catch { return null; } })
    .filter((u) => u && u.hostname === main.url.hostname && /^https?:$/.test(u.protocol))
    .map((u) => u.toString()))];
  const jsBundles = [];
  const bundleGraphql = [];
  for (const scriptUrl of scriptUrls.slice(0, 5)) {
    if (counter.n >= BUDGET.maxTargetRequests - 1) { coverage.push("JS bundle deep-dive stopped at the target-request budget."); break; }
    try {
      const r = await fetchWithPolicy(new URL(scriptUrl), counter, { accept: "*/*" }, { sameHost: main.url.hostname, bodyCap: 512_000 });
      if (r.res.status !== 200) { coverage.push(`Script ${C.sanitizeObservedUrl(scriptUrl)} returned HTTP ${r.res.status}; bundle not analyzed.`); continue; }
      const intel = R.extractJsIntel(r.body, scriptUrl);
      intel.truncated = r.truncated;
      // Source-map presence: HEAD only, same-host, body never downloaded.
      let sourceMapStatus = null;
      if (intel.sourceMap && !intel.sourceMap.startsWith("data:") && counter.n < BUDGET.maxTargetRequests) {
        try {
          const mapUrl = new URL(intel.sourceMap, scriptUrl);
          if (mapUrl.hostname === main.url.hostname) {
            const head = await fetchWithPolicy(mapUrl, counter, { accept: "*/*" }, { sameHost: main.url.hostname, method: "HEAD" });
            sourceMapStatus = head.res.status;
          } else coverage.push(`Source map for ${C.sanitizeObservedUrl(scriptUrl)} is hosted off-host; not checked (same-host rule).`);
        } catch { sourceMapStatus = null; }
      }
      intel.sourceMapStatus = sourceMapStatus;
      // Phase 3B: DOM XSS static source->sink analysis on the fetched
      // bundle (passive, no execution; candidate confidence).
      const domFindings = domXssFindings(r.body, scriptUrl);
      intel.domXssFlows = domFindings.length;
      findings.push(...domFindings);
      jsBundles.push(intel);
      bundleGraphql.push(R.detectGraphql(r.body));
      findings.push(...R.jsIntelFindings(intel, { sourceMapStatus }));
      // Reuse context-aware secret detection on bundle text; dedupe vs HTML.
      const seenFp = new Set(findings.map((f) => f.fingerprint));
      for (const f of C.checkSecrets(r.body, scriptUrl).findings)
        if (!seenFp.has(f.fingerprint)) findings.push(f);
    } catch (e) { coverage.push(`Script fetch failed for ${C.sanitizeObservedUrl(scriptUrl)} (${e.message}); bundle not analyzed.`); }
  }
  if (scriptUrls.length > 5) coverage.push(`JS deep-dive analyzed 5 of ${scriptUrls.length} same-host scripts (cap); remaining bundles not fetched.`);
  if (surface.scripts.length && !scriptUrls.length) coverage.push("All page scripts are cross-host; none fetched (Phase 2A fetches same-host bundles only).");
  const jsEndpoints = [...new Set(jsBundles.flatMap((b) => b.endpoints))];
  const jsRoutes = [...new Set(jsBundles.flatMap((b) => b.routes))];
  surface.endpoints = [...new Set([...surface.endpoints, ...jsEndpoints])].slice(0, 100);

  // GraphQL passive fingerprint (HTML + bundles; no query sent).
  const htmlGraphql = R.detectGraphql(main.body);
  const graphql = {
    detected: htmlGraphql.detected || bundleGraphql.some((g) => g.detected),
    endpoints: [...new Set([...htmlGraphql.endpoints, ...bundleGraphql.flatMap((g) => g.endpoints)])].slice(0, 10),
    signals: [...new Set([...htmlGraphql.signals, ...bundleGraphql.flatMap((g) => g.signals)])],
  };
  const gqlFinding = R.graphqlFinding(graphql, finalUrl);
  if (gqlFinding) findings.push(gqlFinding);

  // Public-data enrichment in parallel; each degrades independently.
  const [tlsRes, rdap, ct, dnsA, dnsAAAA, dnsNS, dnsMX, spf, dmarc, caa, vulns] = await Promise.all([
    isHttps ? tlsInfo(v.host) : Promise.resolve(null),
    jsonOrNull(`https://rdap.org/domain/${encodeURIComponent(domain)}`, 8000),
    fetchCtSubdomains(domain),
    doh(v.host, "A"), doh(v.host, "AAAA"), doh(domain, "NS"), doh(domain, "MX"),
    doh(domain, "TXT"), doh(`_dmarc.${domain}`, "TXT"), doh(domain, "CAA"),
    enrichVulns(libs),
  ]);
  // DKIM selector probing via DoH TXT (third-party DNS data, capped list).
  const dkim = await Promise.all(R.DKIM_SELECTORS.map(async (selector) => {
    const answers = await doh(`${selector}._domainkey.${domain}`, "TXT");
    const record = (answers || []).map((a) => R.parseDkimRecord(a)).find(Boolean) || null;
    return { selector, record };
  }));
  const dkimResult = R.dkimFindings(domain, dkim);
  findings.push(...dkimResult.findings); negatives.push(...dkimResult.negatives);
  // Subdomain takeover candidates: DNS-only (CNAME + target resolution via
  // DoH), cap 10 CT names, NO HTTP probing of discovered hosts.
  const takeoverChecked = ct.subdomains.slice(0, 10);
  const takeover = [];
  await Promise.all(takeoverChecked.map(async (sub) => {
    const cnameRes = await dohDetailed(sub, "CNAME");
    const cname = cnameRes?.answers?.[0] || null;
    if (!cname || !R.takeoverServiceFor(cname)) return;
    const target = cname.replace(/\.$/, "");
    const [a, aaaa] = await Promise.all([dohDetailed(target, "A"), dohDetailed(target, "AAAA")]);
    const dangling = !!a && (a.status === 3 || (!a.answers.length && !!aaaa && !aaaa.answers.length));
    const entry = { subdomain: sub, cname: target, service: R.takeoverServiceFor(cname), dangling: !!dangling };
    takeover.push(entry);
    const f = R.takeoverFinding(entry);
    if (f) findings.push(f);
  }));
  if (ct.subdomains.length > takeoverChecked.length)
    coverage.push(`Subdomain-takeover DNS check capped at ${takeoverChecked.length} of ${ct.subdomains.length} CT names; remainder not checked.`);
  if (takeoverChecked.length && !takeover.length)
    negatives.push(`No takeover-prone CNAMEs among ${takeoverChecked.length} CT subdomain(s) checked (DNS-only)`);
  const dns = C.dnsInventory({ A: dnsA, AAAA: dnsAAAA, NS: dnsNS, MX: dnsMX, TXT: spf, DMARC: dmarc, CAA: caa });
  sources.push("Cloudflare DoH", "RDAP (rdap.org)", ct.source ? `CT logs via ${ct.source}` : "CT logs (unavailable)", "OSV", "CISA KEV", "FIRST EPSS");

  if (tlsRes) {
    if (!tlsRes.authorized) findings.push(C.finding({ checkId: "tls.invalid", title: "TLS certificate validation problem", cwe: "CWE-295", severity: "high", confidence: "confirmed", url: finalUrl, evidence: `Certificate not authorized: ${tlsRes.authorizationError || "unknown"}; issuer ${tlsRes.issuer || "?"}; valid to ${tlsRes.validTo || "?"}`, impact: "Browsers warn; users may be trained to click through, enabling MITM.", remediation: "Install a valid, publicly trusted certificate for this hostname.", references: [], bountyEligibility: "potentially-eligible" }));
    else negatives.push(`TLS certificate valid (${tlsRes.protocol || "TLS"} · issuer ${tlsRes.issuer || "?"} · expires ${tlsRes.validTo || "?"} in ${tlsRes.daysToExpiry} days · ${tlsRes.sanCount} SANs)`);
    if (tlsRes.daysToExpiry !== null && tlsRes.daysToExpiry < 21 && tlsRes.daysToExpiry >= 0)
      findings.push(C.finding({ checkId: "tls.expiring", title: "TLS certificate expires within 21 days", cwe: "CWE-298", severity: "low", confidence: "confirmed", url: finalUrl, evidence: `Valid to ${tlsRes.validTo} (${tlsRes.daysToExpiry} days).`, impact: "Expiry outage / browser warnings if renewal fails.", remediation: "Automate renewal (ACME) and alert at 30 days.", references: [] }));
    if (["TLSv1", "TLSv1.1"].includes(tlsRes.protocol))
      findings.push(C.finding({ checkId: "tls.old-protocol", title: `Deprecated TLS protocol negotiated (${tlsRes.protocol})`, cwe: "CWE-327", severity: "medium", confidence: "confirmed", url: finalUrl, evidence: `Negotiated protocol: ${tlsRes.protocol}`, impact: "Deprecated protocol with known weaknesses.", remediation: "Disable TLS 1.0/1.1; require TLS 1.2+.", references: [] }));
  } else if (isHttps) coverage.push("TLS handshake details unavailable.");

  // DNS email-auth posture (informational hygiene)
  const spfRec = dns.spf;
  if (!spfRec) findings.push(C.finding({ checkId: "dns.spf.missing", title: "No SPF record", cwe: "CWE-290", severity: "low", confidence: "informational", url: `https://${domain}`, evidence: `No v=spf1 TXT record on ${domain}.`, impact: "Domain is easier to spoof in email.", remediation: "Publish an SPF record ending in -all.", references: [] }));
  else negatives.push(`SPF record present (${C.truncate(spfRec, 160)})`);
  const dmarcRec = dns.dmarc;
  if (!dmarcRec) findings.push(C.finding({ checkId: "dns.dmarc.missing", title: "No DMARC record", cwe: "CWE-290", severity: "low", confidence: "informational", url: `https://${domain}`, evidence: `No v=dmarc1 TXT record on _dmarc.${domain}.`, impact: "Spoofed mail has no receiver policy/reporting.", remediation: "Publish DMARC, progressing p=none → quarantine → reject.", references: [] }));
  else if (/p=none/i.test(dmarcRec)) findings.push(C.finding({ checkId: "dns.dmarc.none", title: "DMARC policy is p=none (monitor only)", cwe: "CWE-290", severity: "info", confidence: "informational", url: `https://${domain}`, evidence: C.truncate(dmarcRec, 200), impact: "Spoofed mail is not quarantined/rejected.", remediation: "Move to p=quarantine then p=reject after report review.", references: [] }));
  else negatives.push(`DMARC enforcing policy present (${C.truncate(dmarcRec, 160)})`);
  if (!dns.caa.length) findings.push(C.finding({ checkId: "dns.caa.missing", title: "No CAA record", cwe: "CWE-295", severity: "info", confidence: "informational", url: `https://${domain}`, evidence: `No CAA records on ${domain}.`, impact: "Any CA may issue certificates for the domain.", remediation: "Publish CAA records naming your CA(s).", references: [] }));
  else negatives.push(`CAA record present (${C.truncate(dns.caa.join("; "), 160)})`);

  // RDAP domain profile
  let domainProfile = null;
  if (rdap) {
    const events = Object.fromEntries((rdap.events || []).map((e) => [e.eventAction, e.eventDate]));
    const ageDays = events.registration ? Math.floor((Date.now() - new Date(events.registration)) / 86400000) : null;
    domainProfile = { registrar: rdap.entities?.find((e) => e.roles?.includes("registrar"))?.vcardArray?.[1]?.find((x) => x[0] === "fn")?.[3] || null, registered: events.registration || null, expires: events.expiration || null, ageDays, status: rdap.status || [] };
    if (ageDays !== null && ageDays < 30) findings.push(C.finding({ checkId: "domain.new", title: "Domain registered less than 30 days ago", cwe: "CWE-1021", severity: "info", confidence: "informational", url: `https://${domain}`, evidence: `Registered ${events.registration} (${ageDays} days ago) per RDAP.`, impact: "New domains are a phishing/scam risk signal (context, not proof).", remediation: "N/A — trust signal for visitors.", references: [] }));
  } else coverage.push("RDAP lookup unavailable for this domain.");

  // CT subdomains (discovered ≠ authorized to test)
  const subdomains = ct.subdomains;
  if (!ct.source) coverage.push("Certificate Transparency unavailable (crt.sh timed out/failed and Cert Spotter fallback returned nothing); subdomain list incomplete.");
  else if (ct.truncated) coverage.push(`CT subdomain list truncated at ${subdomains.length} shown (${ct.total} unique names from ${ct.source}); list is a sample, not exhaustive.`);
  else if (ct.partial) coverage.push(`CT subdomain list is partial — first page only from ${ct.source}; ${subdomains.length} name(s) shown is not a complete enumeration.`);

  // Library CVE candidates
  for (const vuln of vulns) {
    findings.push(C.finding({
      checkId: "lib.vulnerable-version", title: `${vuln.library.package} ${vuln.library.version} matches known vulnerability ${vuln.cves[0] || vuln.osvId}`,
      cwe: "CWE-1104", severity: vuln.kev ? "high" : "medium", confidence: "candidate", url: finalUrl,
      evidence: `Version evidence in page: "${vuln.library.evidence}". OSV ${vuln.osvId}${vuln.cves.length ? ` (${vuln.cves.join(", ")})` : ""}: ${vuln.summary} Version-string match only — backports/custom builds may already be patched; not proof of exploitability.`,
      impact: "If the vulnerable code path is reachable, known exploits may apply.",
      remediation: `Upgrade ${vuln.library.package} to a fixed version; verify against OSV advisory.`,
      references: [`https://osv.dev/vulnerability/${vuln.osvId}`], bountyEligibility: "needs-validation",
      extra: { kev: !!vuln.kev, epss: vuln.epss || null, cves: vuln.cves },
    }));
  }
  if (libs.length && !vulns.length) negatives.push(`No OSV advisories for detected library versions (${libs.map((l) => `${l.package}@${l.version}`).join(", ")})`);

  coverage.push("Tier 1 passive only (Phase 2A/3B): up to 5 same-host JS bundles fetched for endpoint/route/source-map inventory, DOM XSS static source->sink analysis (candidate only, no execution), and source maps HEAD-checked; no crawling, no parameter testing, no exposed-file probing, no authenticated areas, no business-logic/IDOR checks. A clean result means no findings from these checks — not that the site is secure.");
  coverage.push("JavaScript-rendered content is not executed; SPA-only surface may be missed.");

  // Slice 5 ML triage: attaches a true-positive probability and (active
  // mode only) reorders WITHIN each confidence class. It can never
  // create/delete/severity-change a finding — see lib/triage.js contract.
  const rankedFindings = applyTriage(findings);
  const triage = triageNote();
  if (triage) coverage.push(triage);

  const counts = {};
  for (const f of findings) { counts[f.severity] = (counts[f.severity] || 0) + 1; counts[f.confidence] = (counts[f.confidence] || 0) + 1; }

  return {
    // 24 hex chars (96 bits): reports are private-by-link once persisted,
    // so ids must be unguessable. Old 8-char ids still open from localStorage.
    id: randomBytes(12).toString("hex"), tier: 1, rulesetVersion: "tier1-0.5.0",
    target: { input: rawUrl, normalized: v.url.toString(), finalUrl, host: v.host, domain, redirectChain: main.chain, status: main.res.status, bodyHash: main.bodyHash, truncated: main.truncated },
    startedAt: new Date(started).toISOString(), durationMs: Date.now() - started,
    requestsUsed: counter.n, requestBudget: BUDGET.maxTargetRequests,
    profile: { tech, libraries: libs, tls: tlsRes, domain: domainProfile, securityTxt, dns, waf, dkim, graphql, headers: C.headerInventory(main.res.headers), cookies: C.cookieInventory(setCookies) },
    surface: { ...surface, jsBundles, jsRoutes, takeover, subdomains, subdomainTotal: ct.total, subdomainSource: ct.source, subdomainPartial: !!ct.partial, subdomainNote: "Discovered via Certificate Transparency. Discovery is not authorization to test these hosts." },
    findings: rankedFindings, negatives, coverage, counts, sources, triage,
    chains: discoverChains(rankedFindings, {}).chains,
    owaspCoverage: buildOwaspCoverage({ findings: rankedFindings }),
  };
}
