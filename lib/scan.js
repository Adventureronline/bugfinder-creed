// Tier-1 passive scan orchestration (slice 1).
// Target requests: primary fetch (+redirects), one CORS Origin probe,
// /.well-known/security.txt. Everything else is third-party public data
// (DoH, RDAP, CT logs, OSV, KEV, EPSS) — no exposed-file probing (Tier 2).
import tls from "node:tls";
import { createHash, randomUUID } from "node:crypto";
import { validateTargetUrl, resolveAndValidate, registrableDomain, USER_AGENT, BUDGET } from "./policy.js";
import * as C from "./checks.js";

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

async function fetchWithPolicy(startUrl, counter, extraHeaders = {}) {
  let url = startUrl;
  const chain = [];
  for (let hop = 0; hop <= BUDGET.maxRedirects; hop++) {
    const v = validateTargetUrl(url.toString());
    if (!v.ok) throw new Error(`Blocked by policy: ${v.error}`);
    await resolveAndValidate(v.host);
    counter.n++;
    const res = await fetch(url, {
      method: "GET", redirect: "manual",
      headers: { "user-agent": USER_AGENT, accept: "text/html,application/xhtml+xml,*/*;q=0.8", ...extraHeaders },
      signal: AbortSignal.timeout(BUDGET.timeoutMs),
    });
    chain.push({ url: url.toString(), status: res.status });
    if ([301, 302, 303, 307, 308].includes(res.status) && res.headers.get("location")) {
      url = new URL(res.headers.get("location"), url);
      try { await res.body?.cancel(); } catch {}
      continue;
    }
    const { buf, truncated } = await readBodyCapped(res);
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

async function doh(name, type) {
  const data = await jsonOrNull(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, 6000, { headers: { accept: "application/dns-json" } });
  return data?.Answer?.map((a) => a.data.replace(/^"|"$/g, "")) || null;
}

function tlsInfo(host) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port: 443, servername: host, timeout: 8000, rejectUnauthorized: false }, () => {
      const cert = socket.getPeerCertificate();
      const info = {
        protocol: socket.getProtocol(), authorized: socket.authorized,
        authorizationError: socket.authorizationError || null,
        issuer: cert.issuer?.O || cert.issuer?.CN || null,
        subject: cert.subject?.CN || null,
        validFrom: cert.valid_from || null, validTo: cert.valid_to || null,
        daysToExpiry: cert.valid_to ? Math.floor((new Date(cert.valid_to) - Date.now()) / 86400000) : null,
        sanCount: cert.subjectaltname ? cert.subjectaltname.split(",").length : 0,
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
  if (stRes.status === "fulfilled" && stRes.value.res.status === 200 && /contact:/i.test(stRes.value.body))
    securityTxt = stRes.value.body.slice(0, 300);
  if (!securityTxt) findings.push(C.finding({ checkId: "disclosure.securitytxt.missing", title: "No security.txt disclosure contact", cwe: "CWE-1059", severity: "info", confidence: "informational", url: finalUrl, evidence: "/.well-known/security.txt not found or has no Contact field.", impact: "Researchers have no published channel to report issues.", remediation: "Publish /.well-known/security.txt (RFC 9116).", references: ["https://www.rfc-editor.org/rfc/rfc9116"] }));
  else negatives.push("security.txt present with Contact");

  const tech = C.fingerprint(main.res.headers, main.body);
  const libs = C.detectJsLibraries(main.body);
  const surface = C.extractSurface(main.body, finalUrl);

  // Public-data enrichment in parallel; each degrades independently.
  const [tlsRes, rdap, ct, spf, dmarc, caa, vulns] = await Promise.all([
    isHttps ? tlsInfo(v.host) : Promise.resolve(null),
    jsonOrNull(`https://rdap.org/domain/${encodeURIComponent(domain)}`, 8000),
    jsonOrNull(`https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`, 9000),
    doh(domain, "TXT"), doh(`_dmarc.${domain}`, "TXT"), doh(domain, "CAA"),
    enrichVulns(libs),
  ]);
  sources.push("Cloudflare DoH", "RDAP (rdap.org)", "crt.sh CT logs", "OSV", "CISA KEV", "FIRST EPSS");

  if (tlsRes) {
    if (!tlsRes.authorized) findings.push(C.finding({ checkId: "tls.invalid", title: "TLS certificate validation problem", cwe: "CWE-295", severity: "high", confidence: "confirmed", url: finalUrl, evidence: `Certificate not authorized: ${tlsRes.authorizationError || "unknown"}; issuer ${tlsRes.issuer || "?"}; valid to ${tlsRes.validTo || "?"}`, impact: "Browsers warn; users may be trained to click through, enabling MITM.", remediation: "Install a valid, publicly trusted certificate for this hostname.", references: [], bountyEligibility: "potentially-eligible" }));
    else negatives.push(`TLS certificate valid (${tlsRes.protocol || "TLS"}, expires in ${tlsRes.daysToExpiry} days)`);
    if (tlsRes.daysToExpiry !== null && tlsRes.daysToExpiry < 21 && tlsRes.daysToExpiry >= 0)
      findings.push(C.finding({ checkId: "tls.expiring", title: "TLS certificate expires within 21 days", cwe: "CWE-298", severity: "low", confidence: "confirmed", url: finalUrl, evidence: `Valid to ${tlsRes.validTo} (${tlsRes.daysToExpiry} days).`, impact: "Expiry outage / browser warnings if renewal fails.", remediation: "Automate renewal (ACME) and alert at 30 days.", references: [] }));
    if (["TLSv1", "TLSv1.1"].includes(tlsRes.protocol))
      findings.push(C.finding({ checkId: "tls.old-protocol", title: `Deprecated TLS protocol negotiated (${tlsRes.protocol})`, cwe: "CWE-327", severity: "medium", confidence: "confirmed", url: finalUrl, evidence: `Negotiated protocol: ${tlsRes.protocol}`, impact: "Deprecated protocol with known weaknesses.", remediation: "Disable TLS 1.0/1.1; require TLS 1.2+.", references: [] }));
  } else if (isHttps) coverage.push("TLS handshake details unavailable.");

  // DNS email-auth posture (informational hygiene)
  const spfRec = (spf || []).find((t) => t.toLowerCase().startsWith("v=spf1"));
  if (!spfRec) findings.push(C.finding({ checkId: "dns.spf.missing", title: "No SPF record", cwe: "CWE-290", severity: "low", confidence: "informational", url: `https://${domain}`, evidence: `No v=spf1 TXT record on ${domain}.`, impact: "Domain is easier to spoof in email.", remediation: "Publish an SPF record ending in -all.", references: [] }));
  else negatives.push("SPF record present");
  const dmarcRec = (dmarc || []).find((t) => t.toLowerCase().startsWith("v=dmarc1"));
  if (!dmarcRec) findings.push(C.finding({ checkId: "dns.dmarc.missing", title: "No DMARC record", cwe: "CWE-290", severity: "low", confidence: "informational", url: `https://${domain}`, evidence: `No v=dmarc1 TXT record on _dmarc.${domain}.`, impact: "Spoofed mail has no receiver policy/reporting.", remediation: "Publish DMARC, progressing p=none → quarantine → reject.", references: [] }));
  else if (/p=none/i.test(dmarcRec)) findings.push(C.finding({ checkId: "dns.dmarc.none", title: "DMARC policy is p=none (monitor only)", cwe: "CWE-290", severity: "info", confidence: "informational", url: `https://${domain}`, evidence: dmarcRec.slice(0, 200), impact: "Spoofed mail is not quarantined/rejected.", remediation: "Move to p=quarantine then p=reject after report review.", references: [] }));
  else negatives.push("DMARC enforcing policy present");
  if (!caa?.length) findings.push(C.finding({ checkId: "dns.caa.missing", title: "No CAA record", cwe: "CWE-295", severity: "info", confidence: "informational", url: `https://${domain}`, evidence: `No CAA records on ${domain}.`, impact: "Any CA may issue certificates for the domain.", remediation: "Publish CAA records naming your CA(s).", references: [] }));
  else negatives.push("CAA record present");

  // RDAP domain profile
  let domainProfile = null;
  if (rdap) {
    const events = Object.fromEntries((rdap.events || []).map((e) => [e.eventAction, e.eventDate]));
    const ageDays = events.registration ? Math.floor((Date.now() - new Date(events.registration)) / 86400000) : null;
    domainProfile = { registrar: rdap.entities?.find((e) => e.roles?.includes("registrar"))?.vcardArray?.[1]?.find((x) => x[0] === "fn")?.[3] || null, registered: events.registration || null, expires: events.expiration || null, ageDays, status: rdap.status || [] };
    if (ageDays !== null && ageDays < 30) findings.push(C.finding({ checkId: "domain.new", title: "Domain registered less than 30 days ago", cwe: "CWE-1021", severity: "info", confidence: "informational", url: `https://${domain}`, evidence: `Registered ${events.registration} (${ageDays} days ago) per RDAP.`, impact: "New domains are a phishing/scam risk signal (context, not proof).", remediation: "N/A — trust signal for visitors.", references: [] }));
  } else coverage.push("RDAP lookup unavailable for this domain.");

  // CT subdomains (discovered ≠ authorized to test)
  let subdomains = [];
  if (Array.isArray(ct)) {
    subdomains = [...new Set(ct.flatMap((c) => (c.name_value || "").split("\n")).map((s) => s.trim().toLowerCase().replace(/^\*\./, "")).filter((s) => s.endsWith(domain)))].slice(0, 200);
  } else coverage.push("Certificate Transparency (crt.sh) unavailable or timed out; subdomain list incomplete.");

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

  coverage.push("Tier 1 passive only: no crawling, no parameter testing, no exposed-file probing, no authenticated areas, no business-logic/IDOR checks. A clean result means no findings from these checks — not that the site is secure.");
  coverage.push("JavaScript-rendered content is not executed; SPA-only surface may be missed.");

  const sevRank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const confRank = { confirmed: 0, probable: 1, candidate: 2, informational: 3 };
  findings.sort((a, b) => confRank[a.confidence] - confRank[b.confidence] || sevRank[a.severity] - sevRank[b.severity]);

  const counts = {};
  for (const f of findings) { counts[f.severity] = (counts[f.severity] || 0) + 1; counts[f.confidence] = (counts[f.confidence] || 0) + 1; }

  return {
    id: randomUUID().slice(0, 8), tier: 1, rulesetVersion: "tier1-0.1.0",
    target: { input: rawUrl, normalized: v.url.toString(), finalUrl, host: v.host, domain, redirectChain: main.chain, status: main.res.status, bodyHash: main.bodyHash, truncated: main.truncated },
    startedAt: new Date(started).toISOString(), durationMs: Date.now() - started,
    requestsUsed: counter.n, requestBudget: BUDGET.maxTargetRequests,
    profile: { tech, libraries: libs, tls: tlsRes, domain: domainProfile, securityTxt: !!securityTxt },
    surface: { ...surface, subdomains, subdomainNote: "Discovered via Certificate Transparency. Discovery is not authorization to test these hosts." },
    findings, negatives, coverage, counts, sources,
  };
}
