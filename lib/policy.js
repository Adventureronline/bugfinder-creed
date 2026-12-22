// Egress policy: every target request must pass through here.
// Tier 1 (passive) only in slice 1. Tier 3 capabilities are absent from the codebase.
import dns from "node:dns/promises";
import net from "node:net";

export const USER_AGENT = "BugFinderCreed/0.2 (+https://github.com/Adventureronline/bugfinder-creed; passive security assessment)";
// Phase 2A: 12 -> 20 target requests. Allocation: primary fetch +
// redirects, CORS probe, security.txt, up to 5 same-host JS bundles and
// up to 5 source-map HEAD checks. The counter in lib/scan.js hard-stops
// optional fetches at this cap; DNS/CT/RDAP/OSV are third-party public
// data, not target requests, and are capped separately per source.
export const BUDGET = { maxTargetRequests: 20, maxRedirects: 5, maxBodyBytes: 2_000_000, timeoutMs: 10_000 };

const BLOCKED_HOSTNAMES = new Set(["localhost", "metadata.google.internal", "instance-data"]);
const BLOCKED_SUFFIXES = [".local", ".localhost", ".internal", ".home", ".lan", ".corp", ".intranet"];

export function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return (
      a === 0 || a === 10 || a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||        // CGNAT shared address space
      (a === 169 && b === 254) ||               // link-local incl. cloud metadata 169.254.169.254
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) ||
      (a === 198 && b === 51) || (a === 203 && b === 0) || // TEST-NET, documentation
      a >= 224                                   // multicast + reserved
    );
  }
  if (net.isIPv6(ip)) {
    const s = ip.toLowerCase();
    if (s === "::1" || s === "::") return true;
    if (s.startsWith("fe8") || s.startsWith("fe9") || s.startsWith("fea") || s.startsWith("feb")) return true; // link-local fe80::/10
    if (s.startsWith("fc") || s.startsWith("fd")) return true; // unique-local (incl. fd00:ec2::254)
    if (s.startsWith("ff")) return true; // multicast
    if (s.startsWith("2001:db8")) return true; // documentation
    const mapped = s.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateIp(mapped[1]);
    // IPv4-mapped / NAT64 / 6to4 forms embedding an IPv4 address in hex
    // groups (URL parsers normalise ::ffff:127.0.0.1 to ::ffff:7f00:1).
    const embedded = s.match(/^(?:::ffff:|64:ff9b(?::1)?::)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/) ||
      s.match(/^2002:([0-9a-f]{1,4}):([0-9a-f]{1,4}):/);
    if (embedded) {
      const hi = parseInt(embedded[1], 16), lo = parseInt(embedded[2], 16);
      return isPrivateIp(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
    }
    return false;
  }
  return true; // unparseable -> block
}

// Reject encoded IP tricks (decimal/octal/hex single-number hosts) that URL parsers
// in some stacks reinterpret; Node's URL normalises many, we belt-and-brace.
function looksLikeEncodedIp(host) {
  return /^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host) || /^0\d+\.\d+\.\d+\.\d+$/.test(host);
}

export function validateTargetUrl(raw) {
  if (typeof raw !== "string" || raw.length > 2048) return { ok: false, error: "URL missing or too long." };
  let input = raw.trim();
  if (!/^https?:\/\//i.test(input)) input = "https://" + input;
  let url;
  try { url = new URL(input); } catch { return { ok: false, error: "Not a valid URL." }; }
  if (!["http:", "https:"].includes(url.protocol)) return { ok: false, error: "Only http/https URLs are allowed." };
  if (url.username || url.password) return { ok: false, error: "URLs with embedded credentials are rejected." };
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || !host.includes(".")) return { ok: false, error: "Host must be a public domain name." };
  if (BLOCKED_HOSTNAMES.has(host) || BLOCKED_SUFFIXES.some((s) => host.endsWith(s)))
    return { ok: false, error: "Internal hostnames are blocked." };
  if (looksLikeEncodedIp(host)) return { ok: false, error: "Encoded IP hosts are blocked." };
  if (net.isIP(host) && isPrivateIp(host)) return { ok: false, error: "Private/reserved IP targets are blocked." };
  const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
  if (![80, 443].includes(port)) return { ok: false, error: "Only ports 80 and 443 are allowed in Tier 1." };
  url.hash = "";
  return { ok: true, url, host, port };
}

export async function resolveAndValidate(host) {
  if (net.isIP(host)) return { ips: [host] };
  const records = await dns.lookup(host, { all: true, verbatim: true });
  const ips = [...new Set(records.map((r) => r.address))];
  if (!ips.length) throw new Error("DNS resolution returned no addresses.");
  for (const ip of ips) if (isPrivateIp(ip)) throw new Error(`Host resolves to a private/reserved address (${ip}); blocked.`);
  return { ips };
}

// Registrable domain approximation (last two labels, three for known ccSLDs).
// Full Public Suffix List handling lands with ownership verification (slice 3).
const CC_SLDS = new Set(["co.uk","org.uk","com.au","net.au","co.in","com.br","co.jp","com.cn","co.nz","com.sg","co.za","com.mx","com.tr","co.kr","com.tw","com.hk"]);
export function registrableDomain(host) {
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const last2 = parts.slice(-2).join(".");
  return CC_SLDS.has(last2) ? parts.slice(-3).join(".") : last2;
}
