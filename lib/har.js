// HAR import (Phase 2B): turn a browser-recorded HAR into crawl seeds.
//
// Credential contract: a HAR contains live session cookies / bearer
// tokens. This parser NEVER returns header values or POST bodies — only
// header *names* are kept (so the user can see which auth scheme the
// recording used), sensitive query parameters are stripped from seed
// URLs, and non-GET entries are dropped entirely (recorded, not
// replayed). Pure + browser-safe: the /tier2 UI parses the file
// client-side and sends only the stripped seeds to the server.
export const HAR_MAX_SEEDS = 50;
const SENSITIVE_PARAM = /(?:pass|pwd|token|secret|csrf|session|auth|otp|pin|cvv|card|api[_-]?key|access[_-]?token|refresh)/i;

export function stripSensitiveParams(url) {
  const u = new URL(url);
  let stripped = 0;
  for (const key of [...u.searchParams.keys()])
    if (SENSITIVE_PARAM.test(key)) { u.searchParams.delete(key); stripped++; }
  u.hash = "";
  return { url: u.toString(), stripped };
}

// parseHar(input, { host?, maxSeeds? }) -> { ok, error?, seeds, headerNames, stats }
// input: HAR object or JSON string. host: when given, only exact-host
// entries become seeds (the engine re-checks scope per request anyway).
// seeds: [{ url, params: [names], source: "har" }]
export function parseHar(input, { host = null, maxSeeds = HAR_MAX_SEEDS } = {}) {
  let har = input;
  if (typeof input === "string") {
    try { har = JSON.parse(input); }
    catch { return { ok: false, error: "HAR file is not valid JSON.", seeds: [], headerNames: [], stats: {} }; }
  }
  const entries = har?.log?.entries;
  if (!Array.isArray(entries))
    return { ok: false, error: "Not a HAR file: log.entries array missing.", seeds: [], headerNames: [], stats: {} };

  const cap = Math.min(maxSeeds, HAR_MAX_SEEDS);
  const seeds = [];
  const seen = new Set();
  const headerNames = new Set();
  const stats = {
    entries: entries.length, getKept: 0, nonGetDropped: 0, offHostDropped: 0,
    invalidDropped: 0, sensitiveParamsStripped: 0, duplicatesDropped: 0, truncated: false,
  };
  for (const entry of entries) {
    const req = entry?.request;
    if (!req || typeof req.url !== "string") { stats.invalidDropped++; continue; }
    // Header names only — values (Cookie/Authorization/…) never leave here.
    for (const h of req.headers || [])
      if (h && typeof h.name === "string" && !h.name.startsWith(":"))
        headerNames.add(h.name.toLowerCase());
    if (String(req.method || "GET").toUpperCase() !== "GET") { stats.nonGetDropped++; continue; }
    let url;
    try { url = new URL(req.url); } catch { stats.invalidDropped++; continue; }
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) {
      stats.invalidDropped++; continue;
    }
    if (host && url.hostname.toLowerCase().replace(/\.$/, "") !== String(host).toLowerCase()) {
      stats.offHostDropped++; continue;
    }
    const { url: clean, stripped } = stripSensitiveParams(url.toString());
    stats.sensitiveParamsStripped += stripped;
    if (seen.has(clean)) { stats.duplicatesDropped++; continue; }
    seen.add(clean);
    if (seeds.length >= cap) { stats.truncated = true; continue; }
    const params = [...new URL(clean).searchParams.keys()];
    seeds.push({ url: clean, params, source: "har" });
    stats.getKept++;
  }
  return { ok: true, seeds, headerNames: [...headerNames].sort(), stats };
}
