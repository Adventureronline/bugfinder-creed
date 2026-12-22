// Phase 6A file-upload + SSTI/XXE canaries (opt-in, verified/runner only).
//
// Safety contract:
//  * Upload: ONE user-designated endpoint + multipart field name, at
//    most 4 uploads of harmless plain-text/SVG marker content. No
//    webshell, no executable code, no script statements — the SVG
//    carries a script-shaped COMMENT marker only, and dangerous
//    shapes are filename shapes (.php.txt double extension,
//    .txt%00.txt literal null-byte name), never code. Served-back
//    fetches only follow a URL the target itself returned (or a
//    user-designated served-base), scope-checked by the caller.
//    Findings carry cleanup guidance naming the canary files.
//  * SSTI: arithmetic canaries only ({{7*7}} / ${7*7} / #{7*7}
//    wrapped in unique markers, plus a {{7*'7'}} distinction probe
//    after a hit). No object/attribute access, no config reads.
//    Cap 6 parameters.
//  * XXE: ONE designated XML endpoint, at most 2 POSTs: a single
//    internal entity expanding to a marker (no billion-laughs, no
//    parameter entities, no file://), and — only when a canary is
//    configured — one external entity pointing at OUR signed canary
//    URL (blind-SSRF infra reuse; no internal address targeted).
//  * Marker/token values are canaries, not secrets; response bodies
//    never enter findings/report beyond status/content-type/verdicts.
import { randomBytes } from "node:crypto";
import { finding, truncate } from "./checks.js";

export const MAX_UPLOADS = 4;
export const MAX_UPLOAD_REQUESTS = 9; // 4 uploads + <=4 served-back + 1 listing
export const MAX_SSTI_PARAMS = 6;
export const MAX_SSTI_REQUESTS_PER_PARAM = 4; // 3 syntaxes + 1 distinction
export const MAX_XXE_REQUESTS = 2;
const FIELD_NAME = /^[A-Za-z_][A-Za-z0-9_.\-[\]]{0,63}$/;
const PARAM_NAME = FIELD_NAME;

function parseDesignatedUrl(raw, baseUrl, label, errors) {
  if (typeof raw !== "string" || !raw.trim()) {
    errors.push(`${label} needs a user-designated endpoint URL (url).`);
    return null;
  }
  try {
    const url = new URL(raw.trim(), baseUrl || undefined);
    if (!["http:", "https:"].includes(url.protocol))
      errors.push(`${label} endpoint URL must be http(s).`);
    if (url.username || url.password)
      errors.push(`${label} endpoint URL must not embed credentials.`);
    url.hash = "";
    return url;
  } catch {
    errors.push(`${label} endpoint URL does not parse.`);
    return null;
  }
}

// --- upload config ----------------------------------------------------
// input: { url, field?, listingUrl?, servedBaseUrl? }
export function validateUploadConfig(input, { baseUrl } = {}) {
  const errors = [];
  let raw = input;
  if (typeof raw === "string") {
    try { raw = JSON.parse(raw); }
    catch { return { ok: false, errors: ["Upload config is not valid JSON."], config: null }; }
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw))
    return { ok: false, errors: ["Upload config must be an object {url, field}."], config: null };
  const url = parseDesignatedUrl(raw.url, baseUrl, "Upload", errors);
  const field = raw.field === undefined || raw.field === "" ? "file" : String(raw.field);
  if (!FIELD_NAME.test(field))
    errors.push(`Upload multipart field name "${field.slice(0, 40)}" is invalid.`);
  let listingUrl = null, servedBaseUrl = null;
  if (raw.listingUrl) listingUrl = parseDesignatedUrl(raw.listingUrl, baseUrl, "Upload listing", errors);
  if (raw.servedBaseUrl) servedBaseUrl = parseDesignatedUrl(raw.servedBaseUrl, baseUrl, "Upload served-base", errors);
  if (errors.length) return { ok: false, errors, config: null };
  return {
    ok: true, errors: [],
    config: {
      url: url.toString(), path: url.pathname, field,
      listingUrl: listingUrl?.toString() || null,
      listingPath: listingUrl?.pathname || null,
      servedBaseUrl: servedBaseUrl?.toString() || null,
      plannedRequests: MAX_UPLOAD_REQUESTS,
    },
  };
}

// The 4 harmless canary files. Content is a plain marker line (SVG:
// marker text + a script-shaped comment, no executable statement).
export function uploadCanaryFiles(token) {
  const marker = `bfc-upload-canary-${token}`;
  return [
    { kind: "plain-text", filename: `bfc-${token}.txt`,
      contentType: "text/plain", content: `${marker}\n`, dangerousShape: false },
    { kind: "double-extension", filename: `bfc-${token}.php.txt`,
      contentType: "text/plain", content: `${marker}\n`, dangerousShape: true },
    { kind: "null-byte-name", filename: `bfc-${token}.txt%00.txt`,
      contentType: "text/plain", content: `${marker}\n`, dangerousShape: true },
    { kind: "svg", filename: `bfc-${token}.svg`,
      contentType: "image/svg+xml", dangerousShape: true,
      content: `<svg xmlns="http://www.w3.org/2000/svg"><script>/* ${marker} script-shaped marker, not executed */</script><text>${marker}</text></svg>\n` },
  ];
}

export function buildMultipart({ field, file, boundary }) {
  const b = boundary || `----bfc${randomBytes(12).toString("hex")}`;
  const body =
    `--${b}\r\n` +
    `Content-Disposition: form-data; name="${field}"; filename="${file.filename}"\r\n` +
    `Content-Type: ${file.contentType}\r\n\r\n` +
    `${file.content}\r\n--${b}--\r\n`;
  return { body, contentType: `multipart/form-data; boundary=${b}` };
}

// Find a stored-file URL the target itself returned. Only URLs that
// mention the canary filename/token or an upload-ish path qualify —
// a bare redirect to a dashboard is not a stored file.
export function extractStoredUrl(body, baseUrl, file, token) {
  const text = String(body || "");
  const candidates = [];
  try {
    const data = JSON.parse(text);
    const walk = (v, key = "") => {
      if (typeof v === "string" && /url|path|location|file|href|src/i.test(key))
        candidates.push(v);
      else if (v && typeof v === "object")
        for (const [k, val] of Object.entries(v)) walk(val, k);
    };
    walk(data);
  } catch { /* not JSON */ }
  for (const m of text.matchAll(/(?:href|src|action)\s*=\s*["']([^"']+)["']/gi))
    candidates.push(m[1]);
  for (const m of text.matchAll(/["'](\/[^"'\s<>]*(?:upload|files?|media|storage)[^"'\s<>]*)["']/gi))
    candidates.push(m[1]);
  for (const raw of candidates) {
    let u;
    try { u = new URL(raw, baseUrl); } catch { continue; }
    if (!["http:", "https:"].includes(u.protocol)) continue;
    const decoded = decodeURIComponent(u.toString());
    if (decoded.includes(file.filename) || decoded.includes(token) ||
        /(?:^|\/)[^/]*(?:uploads?|files?|media|storage)[^/]*(?:\/|$)/i.test(u.pathname) ||
        u.searchParams.has("file"))
      return u.toString();
  }
  return null;
}

function uploadAccepted(res) {
  if (!res || res.error || res.denied || !res.status) return false;
  if (res.status >= 400) return false;
  try {
    const data = JSON.parse(String(res.body || ""));
    if (data && typeof data === "object") {
      if (data.ok === false || data.success === false || data.uploaded === false)
        return false;
      if (typeof data.error === "string" && data.error) return false;
    }
  } catch { /* not JSON: status decides */ }
  return res.status >= 200 && res.status < 400;
}

const headerOf = (res, name) => {
  try { return res?.headers?.get?.(name) || ""; } catch { return ""; }
};

// runUploadChecks({ config, send, token? })
// send({method,url,headers,body,kind}) -> response-like; the caller
// scope/budget-checks every send. Returns findings/negatives/coverage
// plus an advanced summary (filenames/statuses only, no bodies).
export async function runUploadChecks({ config, send, token } = {}) {
  const tok = token || randomBytes(6).toString("hex");
  const marker = `bfc-upload-canary-${tok}`;
  const files = uploadCanaryFiles(tok);
  const findings = [], negatives = [], coverage = [];
  const rows = [];
  let requestsUsed = 0;
  const doSend = async (req) => { requestsUsed++; return send(req); };

  for (const file of files) {
    const { body, contentType } = buildMultipart({ field: config.field, file });
    const res = await doSend({ method: "POST", url: config.url, kind: "upload",
      headers: { "content-type": contentType }, body });
    const row = { kind: file.kind, filename: file.filename,
      uploadStatus: res?.status || 0, accepted: uploadAccepted(res),
      storedPath: null, servedStatus: null, servedContentType: null,
      disposition: null, nosniff: null, markerServed: false,
      predictablePath: false, scopeDenied: Boolean(res?.denied) };
    if (row.accepted) {
      let storedUrl = extractStoredUrl(res.body, config.url, file, tok) ||
        (res.location ? extractStoredUrl(`"${res.location}"`, config.url, file, tok) : null);
      if (!storedUrl && config.servedBaseUrl)
        storedUrl = new URL(file.filename,
          config.servedBaseUrl.endsWith("/") ? config.servedBaseUrl
            : `${config.servedBaseUrl}/`).toString();
      if (storedUrl) {
        row.storedPath = new URL(storedUrl).pathname;
        row.predictablePath =
          decodeURIComponent(storedUrl).includes(file.filename);
        const served = await doSend({ method: "GET", url: storedUrl, kind: "served" });
        row.servedStatus = served?.status || 0;
        row.servedContentType = (served?.contentType ||
          headerOf(served, "content-type") || "").split(";")[0].trim() || null;
        row.disposition = headerOf(served, "content-disposition") || null;
        row.nosniff = /nosniff/i.test(headerOf(served, "x-content-type-options"));
        row.markerServed = Boolean(served && !served.denied && !served.error &&
          served.status >= 200 && served.status < 300 &&
          String(served.body || "").includes(marker));
        row.servedScopeDenied = Boolean(served?.denied);
      }
    }
    rows.push(row);
  }

  // Directory listing of the upload dir (designated, or derived from
  // the first stored path's directory).
  let listing = null;
  const firstStored = rows.find((r) => r.storedPath);
  const listingUrl = config.listingUrl ||
    (firstStored && firstStored.storedPath.includes("/")
      ? new URL(firstStored.storedPath.replace(/[^/]*$/, ""), config.url).toString()
      : null);
  if (listingUrl && rows.some((r) => r.accepted)) {
    const res = await doSend({ method: "GET", url: listingUrl, kind: "listing" });
    const body = String(res?.body || "");
    listing = { path: new URL(listingUrl).pathname, status: res?.status || 0,
      isListing: /<title>Index of \//i.test(body) || /<h1>Index of \//i.test(body) ||
        /<title>listing directory \//i.test(body),
      namesCanary: body.includes(`bfc-${tok}`) };
  }

  const cleanup = `Cleanup: delete the canary file(s) ${rows.filter((r) => r.accepted)
    .map((r) => r.filename).join(", ") || "(none accepted)"} from the upload storage — ` +
    `they contain only the plain marker text "${marker}".`;
  const inline = (r) => r.markerServed &&
    !/attachment/i.test(r.disposition || "");
  const dangerousServed = rows.filter((r) =>
    (r.kind === "double-extension" || r.kind === "null-byte-name") &&
    r.accepted && inline(r));
  const dangerousAccepted = rows.filter((r) =>
    (r.kind === "double-extension" || r.kind === "null-byte-name") && r.accepted);
  if (dangerousServed.length) {
    findings.push(finding({
      checkId: "tier2.upload.dangerous-extension",
      title: `Upload accepts dangerous filename shapes and serves them back inline at ${config.path}`,
      cwe: "CWE-434", severity: "high", confidence: "probable",
      url: config.url.split("?")[0],
      evidence: `Designated upload endpoint ${truncate(config.path, 120)} (field "${config.field}") accepted ` +
        `${dangerousServed.map((r) => `${r.filename} (HTTP ${r.uploadStatus}, served HTTP ${r.servedStatus} as ${r.servedContentType || "unknown type"}, inline)`).join("; ")}. ` +
        `Content was a plain text marker only — no code was uploaded or executed. Acceptance + inline serving of ` +
        `double-extension / null-byte filename shapes is the classic unrestricted-upload precursor: on stacks that ` +
        `route by inner extension or truncate at the null byte, the same path stores an executable file. ${cleanup}`,
      impact: "Unrestricted file upload can lead to stored XSS or remote code execution depending on server handling of the stored file.",
      remediation: "Allowlist extensions AND content types server-side, reject double extensions/null bytes, store uploads outside the web root with random names, serve with Content-Disposition: attachment + X-Content-Type-Options: nosniff.",
      bountyEligibility: "eligible-if-confirmed",
    }));
  } else if (dangerousAccepted.length) {
    findings.push(finding({
      checkId: "tier2.upload.dangerous-extension",
      title: `Upload accepts dangerous filename shapes at ${config.path} (serving not proven)`,
      cwe: "CWE-434", severity: "medium", confidence: "candidate",
      url: config.url.split("?")[0],
      evidence: `${dangerousAccepted.map((r) => `${r.filename} accepted (HTTP ${r.uploadStatus})`).join("; ")} ` +
        `but the stored file was not proven served back inline (no stored URL returned, or served as attachment). ` +
        `Plain marker content only. Verify manually how the stored file is named and served. ${cleanup}`,
      impact: "Dangerous filename shapes reaching storage are one server-handling quirk away from stored XSS/RCE.",
      remediation: "Allowlist extensions AND content types server-side, reject double extensions/null bytes, random stored names, attachment + nosniff serving.",
      bountyEligibility: "eligible-if-confirmed",
    }));
  }
  const svg = rows.find((r) => r.kind === "svg");
  if (svg?.accepted && inline(svg) &&
      /svg|html/i.test(svg.servedContentType || "")) {
    findings.push(finding({
      checkId: "tier2.upload.svg-inline",
      title: `Uploaded SVG served inline as ${svg.servedContentType} at ${config.path} (stored-XSS shape)`,
      cwe: "CWE-434", severity: "high", confidence: "probable",
      url: config.url.split("?")[0],
      evidence: `${svg.filename} accepted (HTTP ${svg.uploadStatus}) and served back inline ` +
        `(HTTP ${svg.servedStatus}, Content-Type ${svg.servedContentType}, no attachment disposition` +
        `${svg.nosniff ? "" : ", no nosniff"}). The canary SVG carried only a script-shaped comment marker — ` +
        `nothing executed — but an SVG with a real script served inline from this origin executes in victims' ` +
        `browsers when viewed directly. ${cleanup}`,
      impact: "Stored XSS via uploaded SVG viewed on the trusted origin (session riding, content injection).",
      remediation: "Sanitize SVGs (strip script/event handlers), or serve uploads from a separate origin / with attachment + nosniff + CSP sandbox.",
      bountyEligibility: "eligible-if-confirmed",
    }));
  }
  const sniffed = rows.filter((r) => inline(r) &&
    /text\/html|application\/x-httpd|application\/x-php/i.test(r.servedContentType || "") &&
    r.kind !== "svg");
  if (sniffed.length && !dangerousServed.length) {
    findings.push(finding({
      checkId: "tier2.upload.content-sniffing",
      title: `Uploaded text canary served as ${sniffed[0].servedContentType} at ${config.path}`,
      cwe: "CWE-434", severity: "medium", confidence: "probable",
      url: config.url.split("?")[0],
      evidence: `${sniffed.map((r) => `${r.filename} served inline as ${r.servedContentType}`).join("; ")} ` +
        `although the uploaded content was plain text${sniffed.some((r) => !r.nosniff) ? " and no X-Content-Type-Options: nosniff was sent" : ""}. ` +
        `Content-type confusion on stored uploads is a stored-XSS precursor. ${cleanup}`,
      impact: "Attacker-controlled uploads rendered as HTML/script on the trusted origin.",
      remediation: "Serve uploads with a fixed safe Content-Type, attachment disposition and nosniff; never derive type from the client filename alone.",
      bountyEligibility: "eligible-if-confirmed",
    }));
  }
  const predictable = rows.filter((r) => r.accepted && r.predictablePath && r.markerServed);
  if (predictable.length) {
    findings.push(finding({
      checkId: "tier2.upload.predictable-path",
      title: `Uploaded files keep predictable client-chosen names at ${config.path}`,
      cwe: "CWE-434", severity: "low", confidence: "probable",
      url: config.url.split("?")[0],
      evidence: `Stored file(s) reachable at client-chosen name(s): ${predictable.map((r) => r.storedPath).join(", ")}. ` +
        `Predictable upload paths let anyone who guesses/enumerates names fetch other users' uploads. ${cleanup}`,
      impact: "Enumeration/guessing of other users' uploaded files.",
      remediation: "Store uploads under random unguessable names and authorize downloads per user.",
      bountyEligibility: "usually-out-of-scope",
    }));
  }
  if (listing?.isListing && listing.namesCanary) {
    findings.push(finding({
      checkId: "tier2.upload.directory-listing",
      title: `Upload directory listing exposed at ${listing.path}`,
      cwe: "CWE-548", severity: "medium", confidence: "probable",
      url: new URL(listing.path, config.url).toString(),
      evidence: `GET ${listing.path} returned an auto-generated directory listing (HTTP ${listing.status}) ` +
        `naming the canary upload(s), so every stored file is enumerable. ${cleanup}`,
      impact: "Full inventory of uploaded files, including other users' uploads.",
      remediation: "Disable directory listing/autoindex on upload storage; require authorization per file.",
      bountyEligibility: "eligible-if-confirmed",
    }));
  }

  const anyAccepted = rows.some((r) => r.accepted);
  const allErrored = rows.every((r) => !r.uploadStatus || r.uploadStatus >= 500 || r.scopeDenied);
  let outcome;
  if (findings.length) outcome = "finding";
  else if (allErrored) {
    outcome = "inconclusive";
    coverage.push(`Upload canaries at ${config.path} inconclusive: every upload errored or was scope-denied ` +
      `(statuses ${rows.map((r) => r.uploadStatus).join("/")}); wrong field name/auth or a non-upload endpoint cannot be distinguished from rejection.`);
  } else {
    outcome = "clean";
    negatives.push(`Upload canaries at ${config.path}: dangerous shapes ` +
      `${dangerousAccepted.length ? "accepted but not served inline" : "rejected"}, SVG ` +
      `${svg?.accepted ? "not served inline as svg/html" : "rejected"}, plain text ` +
      `${rows[0].accepted ? "accepted" : "rejected"}; no inline dangerous serving observed (clean). ${cleanup}`);
  }
  if (anyAccepted && !findings.length && outcome === "clean")
    coverage.push(`Upload cleanup reminder: ${cleanup}`);
  return {
    outcome, findings, negatives, coverage, requestsUsed,
    advanced: {
      enabled: true, path: config.path, field: config.field,
      uploadsPlanned: files.length, requestsUsed,
      requestCap: MAX_UPLOAD_REQUESTS,
      files: rows, listing, verdict: outcome, cleanup,
      contentStored: false,
    },
  };
}

// --- SSTI canaries ------------------------------------------------------
// input: { url?, param? } — designated single param, else the caller
// supplies discovered params one candidate at a time.
export function validateSstiConfig(input, { baseUrl } = {}) {
  const errors = [];
  const raw = input && typeof input === "object" && !Array.isArray(input) ? input : {};
  let url = null;
  if (raw.url) url = parseDesignatedUrl(raw.url, baseUrl, "SSTI", errors);
  const param = raw.param === undefined || raw.param === "" ? null : String(raw.param);
  if (param && !PARAM_NAME.test(param))
    errors.push(`SSTI param name "${param.slice(0, 40)}" is invalid.`);
  if (url && !param)
    errors.push("SSTI designated endpoint needs a param name to inject into.");
  if (errors.length) return { ok: false, errors, config: null };
  return { ok: true, errors: [], config: {
    url: url?.toString() || null, path: url?.pathname || null, param,
    designated: Boolean(url && param),
  } };
}

export const SSTI_SYNTAXES = [
  { name: "double-brace", expr: "{{7*7}}", confirmExpr: "{{7*'7'}}" },
  { name: "dollar-brace", expr: "${7*7}", confirmExpr: null },
  { name: "hash-brace", expr: "#{7*7}", confirmExpr: null },
];

// Pure verdict for one syntax probe response.
export function sstiProbeVerdict(body, token, expr) {
  const text = String(body || "");
  const evaluated = text.includes(`bfc${token}49bfc`);
  const literal = text.includes(expr);
  if (evaluated && !literal) return "evaluated";
  if (literal) return "literal";
  return "absent";
}

// Probe ONE parameter. send(url) -> response-like (caller scope-checks).
export async function runSstiProbe({ url, param, send, token } = {}) {
  const tok = token || randomBytes(6).toString("hex");
  const probes = [];
  let requestsUsed = 0, hit = null;
  for (const syntax of SSTI_SYNTAXES) {
    const u = new URL(url);
    u.searchParams.set(param, `bfc${tok}${syntax.expr}bfc`);
    requestsUsed++;
    const res = await send(u.toString());
    const verdict = !res || res.denied || res.error || !res.status
      ? "error" : sstiProbeVerdict(res.body, tok, syntax.expr);
    probes.push({ syntax: syntax.name, status: res?.status || 0, verdict });
    if (verdict === "evaluated") { hit = syntax; break; }
  }
  let distinction = null;
  if (hit?.confirmExpr) {
    const u = new URL(url);
    u.searchParams.set(param, `bfc${tok}${hit.confirmExpr}bfc`);
    requestsUsed++;
    const res = await send(u.toString());
    const body = String(res?.body || "");
    // Jinja2 renders 7*'7' as string repetition (7777777); Twig and
    // most others render numeric 49. Either non-literal rendering
    // confirms template evaluation and hints at the engine family.
    distinction = body.includes(`bfc${tok}7777777bfc`)
      ? "string-repetition (Jinja2-like)"
      : body.includes(`bfc${tok}49bfc`)
        ? "numeric (Twig/other-like)"
        : body.includes(hit.confirmExpr) ? "literal-on-confirm" : "absent-on-confirm";
    probes.push({ syntax: `${hit.name}-distinction`,
      status: res?.status || 0, verdict: distinction });
  }
  const path = new URL(url).pathname;
  const findings = [], negatives = [], coverage = [];
  let outcome;
  if (hit) {
    outcome = "finding";
    findings.push(finding({
      checkId: "tier2.ssti.canary",
      title: `Probable server-side template injection via parameter "${param}" (${hit.name} arithmetic evaluated)`,
      cwe: "CWE-1336", severity: "high", confidence: "probable",
      url: url.split("?")[0],
      evidence: `GET ${truncate(path, 120)}?${param}=bfc<token>${hit.expr}bfc rendered back as ` +
        `bfc<token>49bfc with the literal expression absent — the server evaluated template arithmetic ` +
        `in user input.${distinction ? ` Distinction probe ${hit.confirmExpr} rendered ${distinction}, ` +
        `confirming template evaluation (engine-family hint only).` : ""} ` +
        `Arithmetic canaries only: no object/attribute access, config read or code execution was attempted. ` +
        `Probable, not confirmed RCE — verify the template context manually.`,
      impact: "SSTI frequently escalates to remote code execution or sensitive-data disclosure via template object access.",
      remediation: "Never render user input as a template; pass it as a context variable with autoescaping, or use a logic-less/sandboxed engine.",
      bountyEligibility: "eligible-if-confirmed",
    }));
  } else if (probes.every((p) => p.verdict === "error")) {
    outcome = "inconclusive";
    coverage.push(`SSTI canaries on ${path}?${param}= inconclusive: every probe errored or was scope-denied.`);
  } else {
    outcome = "clean";
    negatives.push(`SSTI canaries on ${path}?${param}=: {{7*7}}/\${7*7}/#{7*7} ` +
      `${probes.some((p) => p.verdict === "literal") ? "reflected literally" : "not evaluated"} (clean).`);
  }
  return {
    outcome, findings, negatives, coverage, requestsUsed,
    advanced: { path, param, probes, verdict: outcome, distinction,
      syntaxHit: hit?.name || null },
  };
}

// --- XXE canaries -------------------------------------------------------
// input: { url, externalCanary? }
export function validateXxeConfig(input, { baseUrl } = {}) {
  const errors = [];
  let raw = input;
  if (typeof raw === "string") {
    try { raw = JSON.parse(raw); }
    catch { return { ok: false, errors: ["XXE config is not valid JSON."], config: null }; }
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw))
    return { ok: false, errors: ["XXE config must be an object {url}."], config: null };
  const url = parseDesignatedUrl(raw.url, baseUrl, "XXE", errors);
  if (errors.length) return { ok: false, errors, config: null };
  return { ok: true, errors: [], config: {
    url: url.toString(), path: url.pathname,
    externalCanary: raw.externalCanary !== false,
    plannedRequests: MAX_XXE_REQUESTS,
  } };
}

export function xxeInternalPayload(marker) {
  return `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<!DOCTYPE bfc [<!ENTITY bfc "${marker}">]>\n` +
    `<root><value>&bfc;</value></root>`;
}
export function xxeExternalPayload(canaryUrl) {
  return `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<!DOCTYPE bfc [<!ENTITY bfc SYSTEM "${canaryUrl}">]>\n` +
    `<root><value>&bfc;</value></root>`;
}

// Expanded = marker survives outside the DOCTYPE declaration and the
// entity reference itself is gone (a raw echo of our XML fails both).
export function xxeExpansionVerdict(body, marker) {
  const text = String(body || "");
  const withoutDoctype = text.replace(/<!DOCTYPE[\s\S]*?\]>/i, "");
  if (withoutDoctype.includes(marker) && !withoutDoctype.includes("&bfc;"))
    return "expanded";
  if (/doctype|entity/i.test(text) &&
      /not allowed|forbidden|disabled|rejected|parse error/i.test(text))
    return "rejected";
  return "not-expanded";
}

// runXxeChecks({ config, send, marker?, externalCanary? })
// externalCanary: { url, poll } from the blind-SSRF canary infra, or
// null. Cap 2 requests total.
export async function runXxeChecks({ config, send, marker, externalCanary } = {}) {
  const mark = marker || `bfc-xxe-canary-${randomBytes(6).toString("hex")}`;
  const findings = [], negatives = [], coverage = [];
  let requestsUsed = 0;
  const internal = await send({ method: "POST", url: config.url, kind: "xxe-internal",
    headers: { "content-type": "application/xml" },
    body: xxeInternalPayload(mark) });
  requestsUsed++;
  const internalVerdict = !internal || internal.denied || internal.error || !internal.status
    ? "error" : xxeExpansionVerdict(internal.body, mark);
  let external = null;
  if (externalCanary?.url && config.externalCanary) {
    const res = await send({ method: "POST", url: config.url, kind: "xxe-external",
      headers: { "content-type": "application/xml" },
      body: xxeExternalPayload(externalCanary.url) });
    requestsUsed++;
    let hit = false, hitAt = null;
    if (res && !res.denied && !res.error && typeof externalCanary.poll === "function") {
      try {
        const status = await externalCanary.poll();
        hit = Boolean(status?.hit); hitAt = status?.hitAt || null;
      } catch { hit = false; }
    }
    external = { status: res?.status || 0, hit, hitAt };
  }
  if (external?.hit) {
    findings.push(finding({
      checkId: "tier2.xxe.external-entity",
      title: `XXE confirmed: external entity fetched canary URL at ${config.path}`,
      cwe: "CWE-611", severity: "high", confidence: "confirmed",
      url: config.url.split("?")[0],
      evidence: `POST ${truncate(config.path, 120)} with a harmless XML external entity ` +
        `pointing at our signed canary URL caused the target server to fetch it` +
        `${external.hitAt ? ` (hit at ${external.hitAt})` : ""}. No file:// or internal ` +
        `address was targeted; the canary returns fixed text. External-entity resolution is enabled.`,
      impact: "XXE can disclose local files, reach internal services (SSRF) and cause denial of service via entity expansion.",
      remediation: "Disable DTDs/external entities in the XML parser (disallow DOCTYPE or set resolveExternalEntities=false); prefer JSON or a hardened parser config.",
      bountyEligibility: "eligible-if-confirmed",
    }));
  } else if (internalVerdict === "expanded") {
    findings.push(finding({
      checkId: "tier2.xxe.entity-expansion",
      title: `Probable XXE: internal entity expanded at ${config.path}`,
      cwe: "CWE-611", severity: "high", confidence: "probable",
      url: config.url.split("?")[0],
      evidence: `POST ${truncate(config.path, 120)} with a single harmless internal entity ` +
        `(&bfc; = marker) returned the marker expanded in place of the entity reference ` +
        `(HTTP ${internal.status}). No billion-laughs, parameter entities, file:// or external ` +
        `resource${external ? " beyond our signed canary (no hit recorded)" : ""} was attempted. ` +
        `DTD processing is enabled; external-entity reachability is ${external ? "unproven (canary not fetched)" : "untested (no canary configured)"}.`,
      impact: "XXE can disclose local files, reach internal services (SSRF) and cause denial of service via entity expansion.",
      remediation: "Disable DTDs/external entities in the XML parser (disallow DOCTYPE or set resolveExternalEntities=false); prefer JSON or a hardened parser config.",
      bountyEligibility: "eligible-if-confirmed",
    }));
  }
  let outcome;
  if (findings.length) outcome = "finding";
  else if (internalVerdict === "error" && !external) {
    outcome = "inconclusive";
    coverage.push(`XXE canary at ${config.path} inconclusive: the XML POST errored or was scope-denied.`);
  } else {
    outcome = "clean";
    negatives.push(`XXE canaries at ${config.path}: internal entity ` +
      `${internalVerdict === "rejected" ? "rejected (DTD/entities refused)" : "not expanded"}` +
      `${external ? ", external canary not fetched" : ""} (clean).`);
  }
  return {
    outcome, findings, negatives, coverage, requestsUsed,
    advanced: {
      enabled: true, path: config.path, requestsUsed,
      requestCap: MAX_XXE_REQUESTS,
      internal: { status: internal?.status || 0, verdict: internalVerdict },
      external: external
        ? { attempted: true, status: external.status, hit: external.hit }
        : { attempted: false,
            reason: config.externalCanary
              ? "no canary configured" : "external canary not opted in" },
      verdict: outcome, bodiesStored: false,
    },
  };
}
