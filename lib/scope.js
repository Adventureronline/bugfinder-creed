// Scope engine (slice 3): the deny-by-default gate Tier 2 active checks
// will sit behind. Pure function — no DB, no network — so every decision
// is unit-testable and reproducible. Verification proves control of one
// exact host; it never extends to subdomains, parents, or third-party
// services the host happens to use.
import net from "node:net";
import { isPrivateIp } from "./policy.js";

// Sensitive TLDs are excluded from Tier 2 eligibility entirely, even with
// verification: government/military/education hosts are not ours to probe
// from a hosted free-tier scanner.
export const SENSITIVE_SUFFIXES = [".gov", ".mil", ".gov.in", ".nic.in", ".edu"];
export function isSensitiveHost(host) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  return SENSITIVE_SUFFIXES.some((s) => h === s.slice(1) || h.endsWith(s));
}

const BLOCKED_HOSTNAMES = new Set(["localhost", "metadata.google.internal", "instance-data"]);
const BLOCKED_SUFFIXES = [".local", ".localhost", ".internal", ".home", ".lan", ".corp", ".intranet"];

// Strict host validation for verification requests: a bare hostname only.
// No scheme, path, port, credentials, IP literals, or internal names.
export function validateVerifyHost(raw) {
  if (typeof raw !== "string") return { ok: false, error: "Host is required." };
  const host = raw.trim().toLowerCase().replace(/\.$/, "");
  if (!host || host.length > 253) return { ok: false, error: "Host is missing or too long." };
  if (/[\s/@:?#[\]\\]/.test(host) || host.includes("://"))
    return { ok: false, error: "Enter a bare hostname only — no scheme, path, port, or credentials (e.g. example.com)." };
  if (net.isIP(host)) return { ok: false, error: "IP addresses cannot be verified; enter a domain name you control." };
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host))
    return { ok: false, error: "Encoded IP hosts are blocked." };
  if (!host.includes(".")) return { ok: false, error: "Host must be a public domain name (e.g. example.com)." };
  const labels = host.split(".");
  for (const label of labels) {
    if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
      return { ok: false, error: `Invalid hostname label: "${label}".` };
  }
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,}$/.test(tld)) return { ok: false, error: "Host must end in a public top-level domain." };
  if (BLOCKED_HOSTNAMES.has(host) || BLOCKED_SUFFIXES.some((s) => host.endsWith(s)))
    return { ok: false, error: "Internal hostnames cannot be verified." };
  if (isSensitiveHost(host))
    return { ok: false, error: "Sensitive TLDs (.gov, .mil, .gov.in, .nic.in, .edu) are excluded from Tier 2 eligibility entirely, even with verification." };
  return { ok: true, host };
}

// State-changing path segments Tier 2 must never touch, even on a verified
// host: a scanner has no business logging anyone out or deleting things.
export const DENY_PATH_SEGMENTS = new Set([
  "logout", "log-out", "signout", "sign-out", "delete", "destroy",
]);

// Denylist check on the DECODED path: /%6cogout, /logout%2f and
// /delete%3Fx=1 must not slip past a raw-segment comparison (servers
// commonly decode before routing). Decode each segment, re-split on
// separators the decoding may have introduced, then compare.
export function denylistedSegment(pathname) {
  for (const raw of String(pathname || "/").split("/")) {
    if (!raw) continue;
    let decoded = raw;
    try { decoded = decodeURIComponent(raw); } catch { /* keep raw */ }
    for (const part of decoded.toLowerCase().split(/[/?#\\]/)) {
      if (DENY_PATH_SEGMENTS.has(part)) return part;
    }
  }
  return null;
}

function expiryOf(verification) {
  const v = verification?.expiresAt ?? verification?.expires_at ?? null;
  if (!v) return null;
  const t = v instanceof Date ? v.getTime() : Date.parse(v);
  return Number.isNaN(t) ? null : t;
}

// decideScope(url, verification, now) -> { allowed, reasons[], host, path }
// verification: { host, status, expiresAt } | null (latest row for the
// exact host, or null). Deny-by-default; every applicable reason listed.
//
// decideScopeCore shares every non-authorization rule (scheme, port,
// credentials, private/internal/encoded hosts, sensitive TLDs, denylisted
// paths) between the hosted ownership gate and the slice-8 self-hosted
// program-scope adapter. Only the authorization source differs:
// authorize(host) -> { reasons: string[], allowedReason?: string }.
export function decideScope(rawUrl, verification, now = Date.now()) {
  return decideScopeCore(rawUrl, (host) => {
    if (!verification)
      return { reasons: [`Host ${host} has no ownership verification. Tier 2 runs only on verified hosts.`] };
    if (String(verification.host || "").toLowerCase() !== host)
      return { reasons: [`Verification is for ${verification.host}, not ${host}. Verification is per exact host — it does not cover subdomains or parent domains.`] };
    if (verification.status === "revoked")
      return { reasons: [`Verification for ${host} was revoked.`] };
    if (verification.status !== "verified")
      return { reasons: [`Verification for ${host} is "${verification.status || "unknown"}", not verified. Complete the DNS TXT or well-known file check first.`] };
    const exp = expiryOf(verification);
    if (exp === null)
      return { reasons: [`Verification for ${host} has no expiry recorded; treating it as invalid.`] };
    if (exp <= now)
      return { reasons: [`Verification for ${host} expired on ${new Date(exp).toISOString()}. Re-verify to restore Tier 2 eligibility.`] };
    return { reasons: [], allowedReason: `Exact host ${host} is ownership-verified until ${new Date(exp).toISOString()}; scheme, port and path pass scope policy.` };
  });
}

export function decideScopeCore(rawUrl, authorize) {
  const reasons = [];
  if (typeof rawUrl !== "string" || !rawUrl.trim() || rawUrl.length > 2048)
    return { allowed: false, reasons: ["URL missing or too long."], host: null, path: null };
  let input = rawUrl.trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(input)) input = "https://" + input;
  let url;
  try { url = new URL(input); } catch {
    return { allowed: false, reasons: ["Not a valid URL."], host: null, path: null };
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  const path = url.pathname || "/";

  if (!["http:", "https:"].includes(url.protocol))
    reasons.push(`Scheme "${url.protocol.replace(":", "")}" is not allowed; Tier 2 is http/https only.`);
  if (url.username || url.password)
    reasons.push("URLs with embedded credentials are rejected.");
  const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
  if (![80, 443].includes(port))
    reasons.push(`Port ${port} is not allowed; Tier 2 is ports 80/443 only.`);
  if (!host || !host.includes("."))
    reasons.push("Host must be a public domain name.");
  if (BLOCKED_HOSTNAMES.has(host) || BLOCKED_SUFFIXES.some((s) => host.endsWith(s)))
    reasons.push("Internal hostnames are blocked.");
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host))
    reasons.push("Encoded IP hosts are blocked.");
  if (net.isIP(host)) {
    if (isPrivateIp(host)) reasons.push("Private/reserved IP targets are blocked.");
    else reasons.push("IP-literal targets are not eligible; verify a domain name instead.");
  }
  if (isSensitiveHost(host))
    reasons.push("Sensitive TLD (.gov, .mil, .gov.in, .nic.in, .edu): excluded from Tier 2 eligibility entirely, even with verification.");

  const deniedSegment = denylistedSegment(path);
  if (deniedSegment)
    reasons.push(`Path segment "${deniedSegment}" is denylisted: state-changing paths are never probed, even on a verified host.`);

  const auth = authorize(host) || { reasons: ["No authorization source configured."] };
  reasons.push(...(auth.reasons || []));

  if (reasons.length) return { allowed: false, reasons, host, path };
  return {
    allowed: true,
    reasons: [auth.allowedReason || `Host ${host} is authorized; scheme, port and path pass scope policy.`],
    host, path,
  };
}
