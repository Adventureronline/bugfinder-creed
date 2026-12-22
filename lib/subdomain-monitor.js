// Subdomain monitoring + diff alerts v2 (Phase 6C).
//
// Each monitor run snapshots the Certificate-Transparency subdomain
// names the Tier 1 scan already discovered, enriches a bounded prefix
// with DNS-only resolution status (DoH CNAME/A/AAAA — no HTTP request
// is ever sent to a discovered host, same rule as Phase 2A takeover
// checks), and diffs against the previous snapshot. Alerts are derived
// from that diff plus the finding diff and TLS expiry, stored as a
// capped history on the monitor row, and sent in the webhook payload
// v2 as a redacted summary (names/titles/counts only — never evidence,
// report bodies, tokens, or query strings).
//
// Honesty limits, stated in UI/docs: CT lists can be partial (crt.sh
// timeout / Cert Spotter first page), so "disappeared" can mean "not
// in this CT sample" rather than "deleted"; DNS status is checked for
// at most MAX_DNS_CHECKS names per run, the rest are "not-checked";
// a dangling CNAME to a takeover-prone service is a candidate to
// verify manually, never proof of takeover.
import { takeoverServiceFor } from "./recon.js";
import { severityRank } from "./severity.js";
import { redactSecrets } from "./redact.js";
import { USER_AGENT } from "./policy.js";

export const MAX_SNAPSHOT_NAMES = 200;
export const MAX_DNS_CHECKS = 25;
export const MAX_ALERT_HISTORY = 50;
export const CERT_EXPIRY_ALERT_DAYS = 14;

export const ALERT_TYPES = [
  "subdomain.new",
  "subdomain.disappeared",
  "subdomain.dangling-cname",
  "finding.new",
  "cert.expiry",
];

const cleanName = (n) => String(n || "").trim().toLowerCase().replace(/\.$/, "");
const cleanTarget = (n) => cleanName(n);

// Default DNS lookup via Cloudflare DoH (same source as the Tier 1
// scan). Returns { status, answers } or null on any failure — callers
// treat null as "unknown", never as NXDOMAIN.
export async function dohLookup(name, type, fetchImpl = fetch) {
  try {
    const r = await fetchImpl(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
      {
        signal: AbortSignal.timeout(6000),
        headers: { "user-agent": USER_AGENT, accept: "application/dns-json" },
      });
    if (!r.ok) return null;
    const data = await r.json();
    return {
      status: data.Status,
      answers: (data.Answer || []).map((a) => String(a.data).replace(/"\s+"/g, "").replace(/^"|"$/g, "")),
    };
  } catch { return null; }
}

// One name's DNS status. dnsLookup(name, type) is injectable for tests.
// Statuses: resolves | cname | dangling-cname | nxdomain | no-records |
// unknown. takeoverCandidate is true only for a dangling CNAME whose
// target is a known takeover-prone service.
async function checkName(name, dnsLookup) {
  const [cnameRes, aRes] = await Promise.all([
    dnsLookup(name, "CNAME").catch(() => null),
    dnsLookup(name, "A").catch(() => null),
  ]);
  const cname = cnameRes?.answers?.[0] ? cleanTarget(cnameRes.answers[0]) : null;
  if (cname) {
    const service = takeoverServiceFor(cname);
    let dangling = false;
    if (service) {
      const [ta, taaaa] = await Promise.all([
        dnsLookup(cname, "A").catch(() => null),
        dnsLookup(cname, "AAAA").catch(() => null),
      ]);
      dangling = Boolean(ta) && (ta.status === 3 || (!ta.answers.length && Boolean(taaaa) && !taaaa.answers.length));
    }
    return {
      name,
      dnsStatus: dangling ? "dangling-cname" : "cname",
      cname, service: service || null,
      dangling, takeoverCandidate: Boolean(service && dangling),
    };
  }
  if (aRes?.answers?.length)
    return { name, dnsStatus: "resolves", cname: null, service: null, dangling: false, takeoverCandidate: false };
  if (aRes?.status === 3 || cnameRes?.status === 3)
    return { name, dnsStatus: "nxdomain", cname: null, service: null, dangling: false, takeoverCandidate: false };
  if (!aRes && !cnameRes)
    return { name, dnsStatus: "unknown", cname: null, service: null, dangling: false, takeoverCandidate: false };
  return { name, dnsStatus: "no-records", cname: null, service: null, dangling: false, takeoverCandidate: false };
}

// Build the snapshot stored with the scan (report.subdomainSnapshot)
// and on the monitor row. Names come from the scan's CT discovery;
// takeover entries the scan already checked seed the flags, then up to
// MAX_DNS_CHECKS names (takeover-prone first, then alphabetical) get a
// fresh DNS-only status. Everything else stays "not-checked" — never
// silently presented as resolved or gone.
export async function buildSubdomainSnapshot(report, {
  capturedAt = new Date().toISOString(),
  dnsLookup = dohLookup,
  maxDnsChecks = MAX_DNS_CHECKS,
} = {}) {
  const surface = report?.surface || {};
  const takeoverByName = new Map(
    (surface.takeover || []).map((t) => [cleanName(t.subdomain), t]));
  const names = [...new Set((surface.subdomains || []).map(cleanName).filter(Boolean))]
    .sort().slice(0, MAX_SNAPSHOT_NAMES);

  const checkOrder = [
    ...names.filter((n) => takeoverByName.has(n)),
    ...names.filter((n) => !takeoverByName.has(n)),
  ].slice(0, Math.max(0, maxDnsChecks));
  const checked = new Map();
  if (dnsLookup) {
    await Promise.all(checkOrder.map(async (name) => {
      checked.set(name, await checkName(name, dnsLookup));
    }));
  }

  const entries = names.map((name) => {
    if (checked.has(name)) return checked.get(name);
    const t = takeoverByName.get(name);
    if (t) {
      const cname = cleanTarget(t.cname);
      return {
        name,
        dnsStatus: t.dangling ? "dangling-cname" : "cname",
        cname: cname || null,
        service: t.service || takeoverServiceFor(cname),
        dangling: Boolean(t.dangling),
        takeoverCandidate: Boolean(t.dangling && (t.service || takeoverServiceFor(cname))),
      };
    }
    return { name, dnsStatus: "not-checked", cname: null, service: null, dangling: false, takeoverCandidate: false };
  });

  const counts = { total: entries.length, resolves: 0, cname: 0, danglingCname: 0, nxdomain: 0, noRecords: 0, unknown: 0, notChecked: 0, takeoverCandidates: 0 };
  for (const e of entries) {
    if (e.dnsStatus === "resolves") counts.resolves++;
    else if (e.dnsStatus === "cname") counts.cname++;
    else if (e.dnsStatus === "dangling-cname") counts.danglingCname++;
    else if (e.dnsStatus === "nxdomain") counts.nxdomain++;
    else if (e.dnsStatus === "no-records") counts.noRecords++;
    else if (e.dnsStatus === "unknown") counts.unknown++;
    else counts.notChecked++;
    if (e.takeoverCandidate) counts.takeoverCandidates++;
  }

  return {
    version: 2,
    capturedAt,
    scanId: report?.id || null,
    host: report?.target?.host || null,
    domain: report?.target?.domain || null,
    source: surface.subdomainSource || null,
    partial: Boolean(surface.subdomainPartial),
    totalDiscovered: Number(surface.subdomainTotal) || names.length,
    dnsChecked: checked.size,
    dnsCheckCap: Math.max(0, maxDnsChecks),
    counts,
    names: entries,
    note: "CT-discovered names with DNS-only status (no HTTP to discovered hosts). CT can be partial, so absence is not proof of deletion; dangling CNAMEs are takeover candidates to verify manually.",
  };
}

const entryMap = (snapshot) =>
  new Map((snapshot?.names || []).map((e) => [cleanName(e.name), e]));

// Pure snapshot diff. Baseline (no previous) yields empty lists — the
// first run records state, it does not alert on every existing name.
export function diffSubdomainSnapshots(previous, current) {
  if (!previous || !current)
    return { baseline: true, newSubdomains: [], disappeared: [], newlyDangling: [], counts: { new: 0, disappeared: 0, newlyDangling: 0 } };
  const prev = entryMap(previous);
  const curr = entryMap(current);
  const newSubdomains = [...curr.keys()].filter((n) => !prev.has(n)).sort();
  const disappeared = [...prev.keys()].filter((n) => !curr.has(n)).sort();
  const newlyDangling = [...curr.values()]
    .filter((e) => e.takeoverCandidate && !prev.get(cleanName(e.name))?.takeoverCandidate)
    .map((e) => ({ name: e.name, cname: e.cname, service: e.service }))
    .sort((a, b) => a.name.localeCompare(b.name));
  return {
    baseline: false,
    newSubdomains, disappeared, newlyDangling,
    partial: Boolean(previous.partial || current.partial),
    counts: { new: newSubdomains.length, disappeared: disappeared.length, newlyDangling: newlyDangling.length },
  };
}

function alert(type, severity, title, detail, subject, at, scanId) {
  return {
    type, severity,
    title: redactSecrets(String(title)).slice(0, 200),
    detail: redactSecrets(String(detail)).slice(0, 300),
    subject: subject || null,
    at, scanId: scanId || null,
  };
}

// Derive this run's alerts. Finding alerts come from the finding diff
// (severity >= medium only; a first/baseline run has no diff and so
// raises none), subdomain alerts from the snapshot diff, and the cert
// alert from the scan's TLS observation (<14 days, expired included).
export function buildMonitorAlerts({
  report, diff = null, previousSnapshot = null, snapshot = null,
  generatedAt = new Date().toISOString(),
} = {}) {
  const alerts = [];
  const scanId = report?.id || null;
  const subDiff = diffSubdomainSnapshots(previousSnapshot, snapshot);

  for (const name of subDiff.newSubdomains)
    alerts.push(alert("subdomain.new", "low",
      `New subdomain discovered: ${name}`,
      "Appeared in Certificate Transparency since the previous monitor run. Discovery is not authorization to test it.",
      name, generatedAt, scanId));
  for (const name of subDiff.disappeared)
    alerts.push(alert("subdomain.disappeared", "low",
      `Subdomain no longer in CT snapshot: ${name}`,
      subDiff.partial
        ? "Absent from this run's CT list, which was partial — this can be a sampling gap, not proof of deletion."
        : "Absent from this run's CT list. Verify whether the record/certificate was intentionally removed.",
      name, generatedAt, scanId));
  for (const d of subDiff.newlyDangling)
    alerts.push(alert("subdomain.dangling-cname", "medium",
      `Newly dangling CNAME (takeover candidate): ${d.name}`,
      `${d.name} CNAME → ${d.cname} (${d.service || "takeover-prone service"}) and the target does not resolve (DNS-only signal). Verify manually; remove the record or re-claim the resource.`,
      d.name, generatedAt, scanId));

  for (const f of diff?.new || []) {
    if (severityRank(f.severity) < severityRank("medium")) continue;
    alerts.push(alert("finding.new", String(f.severity).toLowerCase(),
      `New ${f.severity} finding: ${f.title}`,
      `Check ${f.checkId || "unknown"} (${f.confidence || "unknown"} confidence) appeared since the previous monitor run.`,
      f.checkId || null, generatedAt, scanId));
  }

  const tls = report?.profile?.tls;
  const days = tls?.daysToExpiry;
  if (typeof days === "number" && days < CERT_EXPIRY_ALERT_DAYS)
    alerts.push(alert("cert.expiry", days < 0 ? "high" : "medium",
      days < 0
        ? `TLS certificate expired ${Math.abs(days)} day(s) ago`
        : `TLS certificate expires in ${days} day(s)`,
      `Certificate for ${report?.target?.host || "the monitored host"} is valid to ${tls.validTo || "unknown"} (<${CERT_EXPIRY_ALERT_DAYS} days). Automate renewal (ACME).`,
      report?.target?.host || null, generatedAt, scanId));

  return { alerts, subdomainDiff: subDiff };
}

// Append to the stored history, capped. History is chronological;
// the UI renders newest first.
export function mergeAlertHistory(existing, newAlerts, cap = MAX_ALERT_HISTORY) {
  const prior = Array.isArray(existing) ? existing : [];
  return [...prior, ...(newAlerts || [])].slice(-Math.max(0, cap));
}
