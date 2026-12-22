// Auth flow automation (Phase 4B): form-login with the user's OWN test
// accounts, behind the same verified-host / program-scope gates as every
// Tier 2 check, opt-in only.
//
// Credential contract (hard): usernames/passwords arrive per-request
// (hosted UI) or from environment variables (runner) and live only in
// local variables for the run. They are never persisted, logged, audited
// or reported — reports carry account labels (A/B), paths, statuses and
// cookie *names* only. Cookie values and CSRF token values likewise never
// leave memory (length/entropy/verdict only).
//
// Safety caps: at most MAX_LOGIN_ATTEMPTS login POSTs per run total
// (normally one per account, never a retry of failed credentials), stop
// the whole flow on MFA/CAPTCHA (manual step — never bypassed) or on
// lockout signals. Every request goes through the engine's scope-checked
// choke-point (`request` injected by lib/tier2.js); redirects are
// followed manually so Set-Cookie is captured at every hop and each hop
// is re-scope-checked.
import { createHash } from "node:crypto";
import { finding } from "./checks.js";

export const MAX_LOGIN_ATTEMPTS = 3;
export const MAX_AUTH_FLOW_REDIRECTS = 3;
export const AUTH_FLOW_CREDENTIAL_ENV = {
  a: { user: "BFC_TEST_USER_A", pass: "BFC_TEST_PASS_A" },
  b: { user: "BFC_TEST_USER_B", pass: "BFC_TEST_PASS_B" },
};

const SESSION_LIKE = /sess|auth|token|login|sid|jwt/i;
const CSRF_NAME = /csrf|xsrf|authenticity[_-]?token|requestverificationtoken|_token$|^token$|nonce/i;
const USERNAME_NAME = /user|email|login|account|handle|identifier/i;
const STATE_CHANGING = /transfer|payment|pay|checkout|order|delete|destroy|update|profile|password|email|settings|account|admin|approve|reject|create|edit|save|withdraw|deposit|send|invite|role|permission/i;

function decodeEntities(s) {
  return String(s ?? "")
    .replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&quot;/gi, '"')
    .replace(/&#0?39;|&apos;/gi, "'").replace(/&amp;/gi, "&");
}

function parseAttrs(attrText) {
  const attrs = {};
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'`=<>]+)))?/g;
  for (const m of String(attrText || "").matchAll(re)) {
    const name = m[1].toLowerCase();
    if (name === "form" || name === "input" || name === "select" ||
        name === "textarea" || name === "button") continue;
    attrs[name] = decodeEntities(m[2] ?? m[3] ?? m[4] ?? "");
  }
  return attrs;
}

function stripTags(html) {
  return decodeEntities(String(html || "").replace(/<[^>]*>/g, " "))
    .replace(/\s+/g, " ").trim();
}

// Parse HTML forms with full input detail (type/name/value/checked).
// Values stay in memory: hidden-field values are needed to submit the
// form (CSRF tokens) but are never copied into reports.
export function parseHtmlForms(html, baseUrl) {
  const forms = [];
  for (const m of String(html || "").matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attrs = parseAttrs(m[1]);
    let action;
    try { action = new URL(attrs.action || baseUrl, baseUrl); }
    catch { continue; }
    action.hash = "";
    const inputs = [];
    for (const im of m[2].matchAll(/<input\b([^>]*)>/gi)) {
      const a = parseAttrs(im[1]);
      if (!a.name) continue;
      inputs.push({
        name: a.name, type: (a.type || "text").toLowerCase(),
        value: a.value ?? "", checked: "checked" in a,
        autocomplete: (a.autocomplete || "").toLowerCase(),
        id: a.id || "", placeholder: a.placeholder || "",
      });
    }
    for (const sm of m[2].matchAll(/<select\b([^>]*)>([\s\S]*?)<\/select>/gi)) {
      const a = parseAttrs(sm[1]);
      if (!a.name) continue;
      const selected = sm[2].match(/<option\b[^>]*\bselected\b[^>]*\bvalue\s*=\s*["']([^"']*)["']/i) ||
        sm[2].match(/<option\b[^>]*\bvalue\s*=\s*["']([^"']*)["']/i);
      inputs.push({ name: a.name, type: "select", value: selected?.[1] ?? "",
        checked: false, autocomplete: "", id: a.id || "", placeholder: "" });
    }
    for (const tm of m[2].matchAll(/<textarea\b([^>]*)>([\s\S]*?)<\/textarea>/gi)) {
      const a = parseAttrs(tm[1]);
      if (!a.name) continue;
      inputs.push({ name: a.name, type: "textarea",
        value: decodeEntities(tm[2]), checked: false,
        autocomplete: "", id: a.id || "", placeholder: a.placeholder || "" });
    }
    const buttons = [];
    for (const bm of m[2].matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/gi)) {
      const a = parseAttrs(bm[1]);
      buttons.push({ name: a.name || "", type: (a.type || "submit").toLowerCase(),
        value: a.value ?? "", text: stripTags(bm[2]).slice(0, 80) });
    }
    forms.push({
      action: action.toString(),
      method: (attrs.method || "get").toLowerCase(),
      enctype: (attrs.enctype || "application/x-www-form-urlencoded").toLowerCase(),
      inputs, buttons,
      text: stripTags(m[2]).slice(0, 300),
      pageUrl: baseUrl,
    });
  }
  return forms;
}

export function csrfField(form) {
  return (form?.inputs || []).find((i) =>
    i.type === "hidden" && CSRF_NAME.test(i.name)) ||
    (form?.inputs || []).find((i) => CSRF_NAME.test(i.name)) || null;
}

// Score forms and pick the login form: must contain a password field;
// username/email field and login-like action break ties. Returns
// { form, usernameField, passwordField, csrfField } or null.
export function discoverLoginForm(htmlOrForms, baseUrl) {
  const forms = Array.isArray(htmlOrForms)
    ? htmlOrForms : parseHtmlForms(htmlOrForms, baseUrl);
  let best = null;
  for (const form of forms) {
    const passwordField = form.inputs.find((i) => i.type === "password");
    if (!passwordField) continue;
    const usernameField = form.inputs.find((i) =>
      ["text", "email", "tel", "search", ""].includes(i.type) &&
      (USERNAME_NAME.test(i.name) || USERNAME_NAME.test(i.id) ||
       i.type === "email" || /username|email/.test(i.autocomplete))) ||
      form.inputs.find((i) => ["text", "email", "tel"].includes(i.type));
    let score = 0;
    if (usernameField) score += 3;
    if (form.method === "post") score += 2;
    if (/login|sign[-_]?in|auth|sso|session/i.test(form.action)) score += 2;
    if (csrfField(form)) score += 1;
    if (!best || score > best.score)
      best = { form, usernameField: usernameField || null, passwordField,
        csrfField: csrfField(form), score };
  }
  if (!best) return null;
  const { score, ...rest } = best;
  return rest;
}

// Token strength from length/charset/shape. The value is never returned.
export function analyzeCsrfToken(value) {
  const t = typeof value === "string" ? value : "";
  if (!t) return { present: false, length: 0, entropyBits: 0, weak: true,
    reasons: ["empty token value"] };
  let charset = 0;
  if (/^[0-9a-fA-F]+$/.test(t)) charset = 16;
  else {
    if (/[0-9]/.test(t)) charset += 10;
    if (/[a-z]/.test(t)) charset += 26;
    if (/[A-Z]/.test(t)) charset += 26;
    if (/[^A-Za-z0-9]/.test(t)) charset += 16;
  }
  const entropyBits = Math.round(t.length * Math.log2(Math.max(charset, 2)));
  const reasons = [];
  if (t.length < 16) reasons.push(`short token (${t.length} characters)`);
  if (entropyBits < 64) reasons.push(`estimated entropy ~${entropyBits} bits (< 64)`);
  let maxRun = 1, run = 1;
  for (let i = 1; i < t.length; i++) {
    if (t.charCodeAt(i) === t.charCodeAt(i - 1) + 1) {
      run++; maxRun = Math.max(maxRun, run);
    } else run = 1;
  }
  if (maxRun >= 6) reasons.push(`contains a ${maxRun}-character sequential run`);
  if (/^\d+$/.test(t)) reasons.push("numeric-only token");
  if (new Set(t).size <= 4 && t.length >= 12)
    reasons.push("very low character diversity (repeated pattern)");
  if (/^\d{10,13}$/.test(t) &&
      Math.abs(Number(t.slice(0, 10)) - Math.floor(Date.now() / 1000)) < 86400 * 365)
    reasons.push("value resembles a Unix timestamp");
  return { present: true, length: t.length, entropyBits,
    weak: reasons.length > 0, reasons };
}

export function isStateChangingForm(form) {
  if (!form || !["post", "put", "patch", "delete"].includes(form.method))
    return false;
  if (form.inputs.some((i) => i.type === "password")) return false; // login
  const haystack = `${form.action} ${form.inputs.map((i) => i.name).join(" ")} ` +
    `${(form.buttons || []).map((b) => b.text).join(" ")}`;
  return STATE_CHANGING.test(haystack);
}

function weakestSameSite(sessionCookies) {
  const values = (sessionCookies || [])
    .map((c) => (c.sameSite || "").toLowerCase()).filter(Boolean);
  if (values.includes("none")) return "none";
  if (!values.length) return null; // absent: browser default (Lax in modern Chrome)
  if (values.includes("lax")) return "lax";
  return "strict";
}

const cleanUrl = (raw) => {
  try {
    const u = new URL(raw);
    u.search = ""; u.hash = "";
    return u.toString();
  } catch { return String(raw || ""); }
};
const pathOf = (raw) => {
  try { return new URL(raw).pathname; } catch { return "(unknown path)"; }
};

// CSRF assessment for state-changing forms. No form is ever submitted
// by this check — presence/strength of the anti-CSRF token plus the
// session cookie's SameSite attribute decide the candidate severity.
export function csrfFormFindings(forms, { pageUrl, sessionCookies = [] } = {}) {
  const findings = [], negatives = [], details = [];
  const sameSite = weakestSameSite(sessionCookies);
  for (const form of forms || []) {
    if (!isStateChangingForm(form)) continue;
    const token = csrfField(form);
    const detail = { actionPath: pathOf(form.action), method: form.method.toUpperCase(),
      tokenField: token?.name || null, sameSite, verdict: "clean" };
    details.push(detail);
    if (!token) {
      if (sameSite === "strict") {
        negatives.push(`State-changing form ${detail.actionPath} has no anti-CSRF token, ` +
          `but the session cookie is SameSite=Strict, which withholds it on cross-site POSTs (mitigated).`);
        detail.verdict = "mitigated-by-samesite-strict";
        continue;
      }
      detail.verdict = "candidate";
      findings.push(finding({
        checkId: "auth.csrf.state-changing-form",
        title: `State-changing form without anti-CSRF token: ${detail.actionPath}`,
        cwe: "CWE-352",
        severity: sameSite === "none" ? "medium" : sameSite === "lax" ? "low" : "medium",
        confidence: "candidate", url: cleanUrl(form.action),
        evidence: `POST form on ${pathOf(pageUrl || form.pageUrl)} submitting to ${detail.actionPath} ` +
          `carries no hidden anti-CSRF token field. Session cookie SameSite: ` +
          `${sameSite || "absent (modern browsers default to Lax, which withholds the cookie on cross-site POSTs, but same-site/subdomain requests still carry it)"}. ` +
          `The form was inspected, never submitted.`,
        impact: "If the endpoint trusts the session cookie alone, a cross-site (or same-site subdomain) page may forge this action in a victim's browser.",
        remediation: "Add a per-session anti-CSRF token (synchronizer pattern, >=128-bit, validated server-side) and keep SameSite=Lax/Strict as defence in depth.",
        bountyEligibility: "eligible-if-confirmed",
      }));
      continue;
    }
    const analysis = analyzeCsrfToken(token.value);
    detail.tokenLength = analysis.length;
    detail.tokenEntropyBits = analysis.entropyBits;
    if (analysis.weak) {
      detail.verdict = "candidate";
      findings.push(finding({
        checkId: "auth.csrf.token-weak",
        title: `Weak anti-CSRF token on form: ${detail.actionPath}`,
        cwe: "CWE-352", severity: "low", confidence: "candidate",
        url: cleanUrl(form.action),
        evidence: `Hidden field "${token.name}" on the ${detail.actionPath} form: ${analysis.reasons.join("; ")} ` +
          `(length ${analysis.length}, estimated entropy ~${analysis.entropyBits} bits; value never stored or reported).`,
        impact: "A guessable/predictable CSRF token defeats the synchronizer defence if an attacker can obtain or derive a valid value.",
        remediation: "Generate CSRF tokens with a CSPRNG (>=128 bits), bind them to the session, and rotate on login.",
        bountyEligibility: "eligible-if-confirmed",
      }));
    } else {
      negatives.push(`State-changing form ${detail.actionPath} carries an anti-CSRF token ` +
        `("${token.name}", length ${analysis.length}, ~${analysis.entropyBits} bits estimated).`);
    }
  }
  return { findings, negatives, details };
}

export function detectMfaOrCaptcha({ status = 0, body = "", headers = null } = {}) {
  const text = String(body || "");
  const reasons = [];
  let kind = null;
  if (/recaptcha|hcaptcha|turnstile|cf-turnstile|g-recaptcha/i.test(text) ||
      /captcha/i.test(text)) {
    kind = "captcha";
    reasons.push("CAPTCHA widget/text present in the response");
  }
  if (/one-time-code/i.test(text) ||
      /\b(otp|totp|mfa|2fa)\b/i.test(text) ||
      /two[- ]factor|authenticator (app|code)|verification code|security code|enter the code/i.test(text) ||
      /<input\b[^>]*\bname\s*=\s*["'][^"']*(otp|totp|mfa|code)[^"']*["']/i.test(text)) {
    kind = kind || "mfa";
    reasons.push("MFA/OTP challenge present in the response");
  }
  const location = headers?.get?.("location") || "";
  if (/mfa|2fa|otp|verify|challenge|captcha/i.test(location)) {
    kind = kind || "mfa";
    reasons.push(`redirect to a challenge path (${pathOf(location)})`);
  }
  return { detected: reasons.length > 0, kind, reasons, status };
}

export function detectLockout({ status = 0, body = "", headers = null } = {}) {
  const text = String(body || "");
  const reasons = [];
  if (status === 429) reasons.push("HTTP 429 (rate limited) on the login attempt");
  if (/account (is )?(locked|disabled|suspended)|too many (login |failed )?attempts|temporarily locked|locked out|try again in \d+ (minute|second)/i.test(text))
    reasons.push("lockout wording present in the response");
  if (headers?.get?.("retry-after") && status >= 400)
    reasons.push("Retry-After header on a failed login response");
  return { detected: reasons.length > 0, reasons };
}

export function detectLoginFailure(body) {
  const text = String(body || "");
  const reasons = [];
  if (/invalid (username|password|credentials|login)|incorrect (username|password|credentials)|wrong password|login failed|authentication failed|credentials (do not|don't) match|user(name)? not found/i.test(text))
    reasons.push("invalid-credentials wording present in the response");
  return { detected: reasons.length > 0, reasons };
}

// ---------- cookie jar (memory-only) ----------

export function parseSetCookie(raw, requestUrl) {
  const parts = String(raw || "").split(";");
  const pair = parts.shift() || "";
  const eq = pair.indexOf("=");
  if (eq <= 0) return null;
  const name = pair.slice(0, eq).trim();
  const value = pair.slice(eq + 1).trim();
  if (!name) return null;
  let host = "", requestPath = "/";
  try {
    const u = new URL(requestUrl);
    host = u.hostname.toLowerCase();
    requestPath = u.pathname || "/";
  } catch { /* keep defaults */ }
  const cookie = {
    name, value, domain: host, hostOnly: true,
    path: requestPath.includes("/")
      ? requestPath.slice(0, requestPath.lastIndexOf("/") + 1) || "/" : "/",
    secure: false, httpOnly: false, sameSite: null,
    maxAge: null, expires: null,
  };
  for (const attr of parts) {
    const [k, ...rest] = attr.trim().split("=");
    const key = k.trim().toLowerCase();
    const val = rest.join("=").trim();
    if (key === "domain" && val) {
      const domain = val.toLowerCase().replace(/^\./, "");
      // Reject cookies for unrelated domains entirely (browser
      // behaviour): a response may only set cookies for its own host
      // or a parent domain of it.
      if (!(host === domain || host.endsWith(`.${domain}`))) return null;
      cookie.domain = domain; cookie.hostOnly = false;
    } else if (key === "path" && val.startsWith("/")) cookie.path = val;
    else if (key === "secure") cookie.secure = true;
    else if (key === "httponly") cookie.httpOnly = true;
    else if (key === "samesite") cookie.sameSite = val || null;
    else if (key === "max-age") cookie.maxAge = Number(val);
    else if (key === "expires") cookie.expires = val;
  }
  return cookie;
}

export function getSetCookies(headers) {
  if (!headers) return [];
  if (typeof headers.getSetCookie === "function") {
    try { return headers.getSetCookie() || []; } catch { /* fall through */ }
  }
  const single = headers.get?.("set-cookie");
  return single ? [single] : [];
}

export class CookieJar {
  constructor() { this.cookies = new Map(); }
  absorb(setCookies, requestUrl) {
    const names = [];
    for (const raw of setCookies || []) {
      const cookie = parseSetCookie(raw, requestUrl);
      if (!cookie) continue;
      // Reject cookies scoped to an unrelated domain (RFC 6265 domain
      // matching): a response may only set cookies for its own host or
      // a parent domain of it.
      let reqHost = "";
      try { reqHost = new URL(requestUrl).hostname.toLowerCase(); } catch { continue; }
      if (!(reqHost === cookie.domain || reqHost.endsWith(`.${cookie.domain}`)))
        continue;
      const key = `${cookie.name}|${cookie.domain}|${cookie.path}`;
      const expired = cookie.maxAge === 0 ||
        (cookie.expires && Date.parse(cookie.expires) <= Date.now());
      if (expired) this.cookies.delete(key);
      else this.cookies.set(key, cookie);
      names.push(cookie.name);
    }
    return names;
  }
  #matches(cookie, url) {
    const host = url.hostname.toLowerCase();
    const domainOk = cookie.hostOnly
      ? host === cookie.domain
      : host === cookie.domain || host.endsWith(`.${cookie.domain}`);
    if (!domainOk) return false;
    if (cookie.secure && url.protocol !== "https:") return false;
    const path = url.pathname || "/";
    return path === cookie.path ||
      (path.startsWith(cookie.path) &&
        (cookie.path.endsWith("/") || path[cookie.path.length] === "/"));
  }
  headerFor(rawUrl) {
    let url;
    try { url = new URL(rawUrl); } catch { return null; }
    const pairs = [...this.cookies.values()]
      .filter((c) => this.#matches(c, url))
      .sort((a, b) => b.path.length - a.path.length)
      .map((c) => `${c.name}=${c.value}`);
    return pairs.length ? pairs.join("; ") : null;
  }
  authHeadersFor(rawUrl) {
    const cookie = this.headerFor(rawUrl);
    return cookie ? { cookie } : {};
  }
  metadata() {
    return [...this.cookies.values()].map((c) => ({
      name: c.name, domain: c.domain, hostOnly: c.hostOnly, path: c.path,
      secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite,
      maxAge: c.maxAge, expires: c.expires, valueLength: c.value.length,
    }));
  }
  names() { return [...new Set([...this.cookies.values()].map((c) => c.name))].sort(); }
  sessionCookies() {
    return this.metadata().filter((c) => SESSION_LIKE.test(c.name));
  }
  // name -> sha256(value) for fixation comparison; values never leave.
  sessionValueHashes() {
    const out = {};
    for (const c of this.cookies.values())
      if (SESSION_LIKE.test(c.name))
        out[c.name] = createHash("sha256").update(c.value).digest("hex");
    return out;
  }
}

export function sessionFixationDecision(preHashes, postHashes) {
  const fixed = [], rotated = [], fresh = [];
  for (const [name, hash] of Object.entries(postHashes || {})) {
    if (!(name in (preHashes || {}))) fresh.push(name);
    else if (preHashes[name] === hash) fixed.push(name);
    else rotated.push(name);
  }
  return {
    verdict: fixed.length ? "probable" : (rotated.length || fresh.length) ? "clean" : "inconclusive",
    fixedCookieNames: fixed, rotatedCookieNames: rotated, freshCookieNames: fresh,
  };
}

// Session lifetime hints from cookie Max-Age/Expires + timeout headers.
// Returns metadata only (durations), never values.
export function sessionTimeoutHints(sessionCookies, headers = null) {
  const hints = [];
  let longestSeconds = null;
  for (const c of sessionCookies || []) {
    let seconds = null;
    if (typeof c.maxAge === "number" && Number.isFinite(c.maxAge) && c.maxAge > 0)
      seconds = c.maxAge;
    else if (c.expires) {
      const t = Date.parse(c.expires);
      if (!Number.isNaN(t)) seconds = Math.round((t - Date.now()) / 1000);
    }
    if (seconds !== null && seconds > 0) {
      longestSeconds = Math.max(longestSeconds || 0, seconds);
      hints.push({ cookie: c.name, lifetimeSeconds: seconds });
    } else {
      hints.push({ cookie: c.name, lifetimeSeconds: null,
        note: "browser-session cookie (no Max-Age/Expires)" });
    }
  }
  for (const header of ["session-timeout", "x-session-timeout", "idle-timeout", "x-idle-timeout"]) {
    const v = headers?.get?.(header);
    if (v && /^\d+$/.test(v.trim()))
      hints.push({ header, lifetimeSeconds: Number(v.trim()) });
  }
  return { hints, longestSeconds,
    longLived: longestSeconds !== null && longestSeconds > 7 * 86400 };
}

export function buildLoginBody(discovered, username, password) {
  const { form, usernameField, passwordField } = discovered;
  if (/multipart/i.test(form.enctype))
    return { ok: false, error: "Login form uses multipart encoding; automated form login is not supported (manual step)." };
  const params = new URLSearchParams();
  for (const input of form.inputs) {
    if (input.name === usernameField?.name) params.set(input.name, username);
    else if (input.name === passwordField?.name) params.set(input.name, password);
    else if (input.type === "hidden") params.set(input.name, input.value);
    else if ((input.type === "checkbox" || input.type === "radio") && input.checked)
      params.set(input.name, input.value || "on");
    else if (["select", "textarea"].includes(input.type) && input.value)
      params.set(input.name, input.value);
    // Other text/password fields (honeypots, second factors) are left
    // out on purpose: filling unknown fields is how scanners trip
    // anti-bot traps and MFA prompts.
  }
  const submit = (form.buttons || []).find((b) => b.type === "submit" && b.name);
  if (submit) params.set(submit.name, submit.value);
  return { ok: true, body: params.toString(),
    fieldNames: [...params.keys()].sort() };
}

// Credentials from environment (runner). `names` lets flags reference
// alternative env var names; values are read here and nowhere else.
export function credentialsFromEnv(env, names = AUTH_FLOW_CREDENTIAL_ENV) {
  const read = (spec) => {
    const username = env?.[spec.user];
    const password = env?.[spec.pass];
    if (typeof username === "string" && username &&
        typeof password === "string" && password)
      return { username, password };
    return null;
  };
  return { a: read(names.a), b: read(names.b) };
}

export function normalizeAuthFlowAccounts(input) {
  // Accepts { a: {username,password}, b: {...} } or
  // [{label, username, password}]. Returns [{label, username, password}]
  // with labels A/B only. Invalid entries are dropped, never echoed.
  const out = [];
  const push = (label, cred) => {
    if (!cred || typeof cred.username !== "string" ||
        typeof cred.password !== "string") return;
    if (!cred.username || !cred.password ||
        cred.username.length > 256 || cred.password.length > 1024) return;
    out.push({ label, username: cred.username, password: cred.password });
  };
  if (Array.isArray(input)) {
    push("A", input[0]); push("B", input[1]);
  } else if (input && typeof input === "object") {
    push("A", input.a); push("B", input.b);
  }
  return out;
}

// Orchestrated auth flow. `request(url, opts)` is the engine choke-point
// (scope/budget/spacing); this module never fetches directly.
export async function runAuthFlow({
  request, loginUrl, protectedUrl = null, transferUrl = null,
  accounts = [], discoveredForms = [], maxAttempts = MAX_LOGIN_ATTEMPTS,
} = {}) {
  const findings = [], negatives = [], coverage = [];
  const accountResults = [];
  const authHeadersByLabel = {};
  const fixation = [];
  let attempts = 0;
  let stoppedReason = null;
  let loginCsrfChecked = false;
  const seenFindingKeys = new Set();
  const pushFinding = (f) => {
    const key = `${f.checkId}|${f.url}|${f.title}`;
    if (seenFindingKeys.has(key)) return;
    seenFindingKeys.add(key);
    findings.push(f);
  };

  const step = (steps, label, method, url, status, cookieNames) =>
    steps.push({ step: label, method, path: pathOf(url), status,
      ...(cookieNames?.length ? { setCookieNames: [...new Set(cookieNames)].sort() } : {}) });

  // One request through the choke-point with jar cookies attached and
  // Set-Cookie absorbed. Redirects are manual (followRedirects:false).
  async function jarRequest(jar, steps, label, url, { method = "GET", body = undefined, headers = {} } = {}) {
    const cookie = jar.headerFor(url);
    const res = await request(url, {
      method, body, followRedirects: false,
      headers: { ...(cookie ? { cookie } : {}), ...headers },
    });
    if (!res) { step(steps, label, method, url, 0); return null; }
    const setNames = jar.absorb(getSetCookies(res.headers), res.url || url);
    step(steps, label, method, url, res.status || 0, setNames);
    return res;
  }

  // Follow redirects manually (GET after 301/302/303; same method only
  // for 307/308 on GET). A POST is never re-sent on redirect: that
  // would be a second login attempt.
  async function followRedirects(jar, steps, label, res, startUrl) {
    let current = res, url = startUrl;
    for (let hop = 0; hop < MAX_AUTH_FLOW_REDIRECTS; hop++) {
      const location = current?.headers?.get?.("location") || current?.location;
      if (!current || current.denied || current.error ||
          ![301, 302, 303, 307, 308].includes(current.status) || !location)
        break;
      const next = new URL(location, url).toString();
      const nextRes = await jarRequest(jar, steps, `${label}-redirect`, next);
      if (!nextRes) return { res: current, url, incomplete: true };
      current = nextRes; url = next;
      if (current.denied || current.error) break;
    }
    return { res: current, url, incomplete: false };
  }

  let primaryJar = null;
  const jarsByLabel = {}; // memory-only, for Phase 7A stateful crawl
  for (const account of accounts.slice(0, 2)) {
    const label = account.label;
    const result = { label, attempted: false, success: false,
      status: "not-attempted", manualStep: null, steps: [],
      cookieNames: [], sessionCookieNames: [], authCaptured: false };
    accountResults.push(result);
    if (stoppedReason) { result.status = "stopped"; continue; }
    if (attempts >= maxAttempts) {
      stoppedReason = `login attempt cap (${maxAttempts}) reached`;
      result.status = "stopped";
      continue;
    }
    const jar = new CookieJar();
    jarsByLabel[label] = jar;
    if (label === "A") primaryJar = jar;

    // 1. Fetch the login page (captures pre-login session + CSRF token).
    const loginGet = await jarRequest(jar, result.steps, "login-page", loginUrl);
    if (!loginGet || loginGet.denied || loginGet.error) {
      result.status = loginGet?.denied ? "scope-denied" : "error";
      coverage.push(`Auth flow account ${label}: login page ${pathOf(loginUrl)} ` +
        `${loginGet?.denied ? "denied by the scope gate" : "could not be fetched"}; no login attempted.`);
      continue;
    }
    const loginPage = await followRedirects(jar, result.steps, "login-page", loginGet, loginUrl);
    const pageRes = loginPage.res;
    if (!pageRes || pageRes.denied || pageRes.error) {
      result.status = pageRes?.denied ? "scope-denied" : "error";
      continue;
    }
    const mfaPre = detectMfaOrCaptcha({ status: pageRes.status, body: pageRes.body, headers: pageRes.headers });
    if (mfaPre.detected) {
      result.status = "manual-step-required";
      result.manualStep = `${mfaPre.kind} challenge on the login page; complete it manually — the scanner never bypasses MFA/CAPTCHA.`;
      stoppedReason = `${mfaPre.kind} challenge detected before login`;
      coverage.push(`Auth flow stopped: ${result.manualStep}`);
      continue;
    }
    const discovered = discoverLoginForm(pageRes.body, loginPage.url);
    if (!discovered) {
      result.status = "login-form-not-found";
      result.manualStep = "No password form found on the login page (JS-rendered or multi-step login?); log in manually and supply session headers instead.";
      coverage.push(`Auth flow account ${label}: ${result.manualStep}`);
      continue;
    }
    if (!discovered.usernameField) {
      result.status = "manual-step-required";
      result.manualStep = "Login form has a password field but no username/email field (multi-step login?); manual step required.";
      coverage.push(`Auth flow account ${label}: ${result.manualStep}`);
      continue;
    }

    // Login-form CSRF (checked once; form is account-independent).
    if (!loginCsrfChecked) {
      loginCsrfChecked = true;
      const token = discovered.csrfField;
      if (!token) {
        pushFinding(finding({
          checkId: "auth.csrf.login-missing",
          title: `Login form without anti-CSRF token: ${pathOf(discovered.form.action)}`,
          cwe: "CWE-352", severity: "low", confidence: "candidate",
          url: cleanUrl(discovered.form.action),
          evidence: `POST login form on ${pathOf(loginPage.url)} carries no hidden anti-CSRF token field. ` +
            `Login CSRF can force a victim's browser to log in as an attacker-controlled account.`,
          impact: "Login CSRF: victim activity may be recorded under an attacker's account and later harvested.",
          remediation: "Add a per-session anti-CSRF token to the login form and validate it server-side; SameSite=Lax/Strict session cookies as defence in depth.",
          bountyEligibility: "usually-out-of-scope",
        }));
      } else {
        const analysis = analyzeCsrfToken(token.value);
        if (analysis.weak) {
          pushFinding(finding({
            checkId: "auth.csrf.token-weak",
            title: `Weak anti-CSRF token on login form: ${pathOf(discovered.form.action)}`,
            cwe: "CWE-352", severity: "low", confidence: "candidate",
            url: cleanUrl(discovered.form.action),
            evidence: `Hidden field "${token.name}" on the login form: ${analysis.reasons.join("; ")} ` +
              `(length ${analysis.length}, estimated entropy ~${analysis.entropyBits} bits; value never stored or reported).`,
            impact: "A guessable CSRF token defeats the synchronizer defence on the login endpoint.",
            remediation: "Generate CSRF tokens with a CSPRNG (>=128 bits), bind them to the session, rotate on login.",
            bountyEligibility: "eligible-if-confirmed",
          }));
        } else {
          negatives.push(`Login form carries an anti-CSRF token ("${token.name}", ` +
            `length ${analysis.length}, ~${analysis.entropyBits} bits estimated).`);
        }
      }
    }

    const preHashes = jar.sessionValueHashes();
    const built = buildLoginBody(discovered, account.username, account.password);
    if (!built.ok) {
      result.status = "manual-step-required";
      result.manualStep = built.error;
      coverage.push(`Auth flow account ${label}: ${built.error}`);
      continue;
    }

    // 2. Exactly one login POST for this account. Never retried.
    attempts++;
    result.attempted = true;
    const actionUrl = discovered.form.action;
    const postRes = await jarRequest(jar, result.steps, "login-submit", actionUrl, {
      method: "POST", body: built.body,
      headers: { "content-type": "application/x-www-form-urlencoded",
        referer: cleanUrl(loginPage.url) },
    });
    if (!postRes || postRes.denied || postRes.error) {
      result.status = postRes?.denied ? "scope-denied" : "error";
      coverage.push(`Auth flow account ${label}: login submission ` +
        `${postRes?.denied ? "denied by the scope gate" : "failed at transport level"}; not retried.`);
      continue;
    }
    const landed = await followRedirects(jar, result.steps, "login-submit", postRes, actionUrl);
    const finalRes = landed.res;
    const finalBody = String(finalRes?.body || "");

    const lockout = detectLockout({ status: postRes.status, body: finalBody, headers: postRes.headers });
    const mfa = detectMfaOrCaptcha({ status: finalRes?.status, body: finalBody, headers: finalRes?.headers });
    if (lockout.detected) {
      result.status = "locked-out";
      result.manualStep = "Lockout/rate-limit signal on login; flow stopped to protect the test account. Wait, unlock manually, and re-check credentials before any further attempt.";
      stoppedReason = "lockout signal detected";
      coverage.push(`Auth flow stopped after account ${label}: ${lockout.reasons.join("; ")}. No further login attempts.`);
      result.cookieNames = jar.names();
      result.sessionCookieNames = jar.sessionCookies().map((c) => c.name);
      continue;
    }
    if (mfa.detected) {
      result.status = "manual-step-required";
      result.manualStep = `${mfa.kind} challenge after credential submission; complete it manually — the scanner never bypasses MFA/CAPTCHA, and no session was captured.`;
      stoppedReason = `${mfa.kind} challenge detected after login`;
      coverage.push(`Auth flow stopped after account ${label}: ${result.manualStep}`);
      result.cookieNames = jar.names();
      result.sessionCookieNames = jar.sessionCookies().map((c) => c.name);
      continue;
    }

    // 3. Success detection.
    const failure = detectLoginFailure(finalBody);
    const stillLoginForm = Boolean(discoverLoginForm(finalBody, landed.url));
    const redirectedAway = [301, 302, 303, 307, 308].includes(postRes.status) &&
      pathOf(new URL(postRes.headers?.get?.("location") || actionUrl, actionUrl).toString()) !==
        pathOf(actionUrl);
    let protectedOk = null;
    if (protectedUrl && !failure.detected) {
      const protGet = await jarRequest(jar, result.steps, "protected-check", protectedUrl);
      if (protGet && !protGet.denied && !protGet.error) {
        const prot = await followRedirects(jar, result.steps, "protected-check", protGet, protectedUrl);
        protectedOk = prot.res?.status === 200 &&
          !discoverLoginForm(String(prot.res?.body || ""), prot.url);
        result.protectedStatus = prot.res?.status ?? null;
      }
    }
    const sessionCookies = jar.sessionCookies();
    const success = !failure.detected && (
      protectedOk === true ||
      (redirectedAway && sessionCookies.length > 0 && !stillLoginForm) ||
      (finalRes?.status === 200 && !stillLoginForm && sessionCookies.length > 0 &&
        /logout|sign out|my account|dashboard|welcome/i.test(finalBody)));
    result.success = Boolean(success);
    result.status = success ? "authenticated"
      : failure.detected || stillLoginForm || protectedOk === false
        ? "login-failed" : "inconclusive";
    result.cookieNames = jar.names();
    result.sessionCookieNames = sessionCookies.map((c) => c.name);

    if (!success) {
      coverage.push(`Auth flow account ${label}: login ${result.status} ` +
        `(HTTP ${postRes.status} on submit${failure.detected ? "; invalid-credentials wording present" : ""}); ` +
        `credentials are never retried automatically — verify the test account manually.`);
      continue;
    }

    // Session capture for existing checks (memory-only).
    const authHeaders = jar.authHeadersFor(protectedUrl || landed.url);
    if (Object.keys(authHeaders).length) {
      authHeadersByLabel[label] = authHeaders;
      result.authCaptured = true;
    }

    // 4. Session fixation + lifetime + cookie flags.
    const fix = sessionFixationDecision(preHashes, jar.sessionValueHashes());
    fixation.push({ label, ...fix });
    if (fix.verdict === "probable") {
      pushFinding(finding({
        checkId: "auth.session.fixation",
        title: "Session id not rotated on login (fixation)",
        cwe: "CWE-384", severity: "medium", confidence: "probable",
        url: cleanUrl(loginUrl),
        evidence: `Session cookie(s) ${fix.fixedCookieNames.join(", ")} had the identical value before and after ` +
          `successful login for test account ${label} (compared by sha256 in memory; values never stored). ` +
          `The server did not rotate the session id at the authentication boundary.`,
        impact: "An attacker who can plant a session id (subdomain cookie setting, shared link) can fixate a victim's authenticated session.",
        remediation: "Rotate/regenerate the session id on login (and on privilege change); invalidate the pre-login session server-side.",
        bountyEligibility: "eligible-if-confirmed",
      }));
    } else if (fix.verdict === "clean") {
      negatives.push(`Session rotation on login (account ${label}): ` +
        `${[...fix.rotatedCookieNames, ...fix.freshCookieNames].join(", ") || "session cookie"} ` +
        `issued/rotated at the authentication boundary.`);
    }
    const timeout = sessionTimeoutHints(sessionCookies, finalRes?.headers);
    result.sessionTimeout = timeout;
    if (timeout.longLived) {
      pushFinding(finding({
        checkId: "auth.session.long-lived",
        title: "Long-lived session cookie lifetime",
        cwe: "CWE-613", severity: "low", confidence: "probable",
        url: cleanUrl(loginUrl),
        evidence: `Session cookie lifetime hint: longest observed ${Math.round(timeout.longestSeconds / 86400)} day(s) ` +
          `(${timeout.hints.map((h) => `${h.cookie || h.header}=${h.lifetimeSeconds ?? "browser-session"}s`).join(", ")}). ` +
          `Cookie values never stored.`,
        impact: "A stolen session token stays valid for a long window; idle/absolute timeouts bound the exposure.",
        remediation: "Apply idle and absolute session timeouts appropriate to the app (hours, not weeks) and rotate on privilege change.",
        bountyEligibility: "usually-out-of-scope",
      }));
    }
    const flagIssues = [];
    for (const c of sessionCookies) {
      if (!c.httpOnly) flagIssues.push(`${c.name} missing HttpOnly`);
      if (/^https:/i.test(loginUrl) && !c.secure) flagIssues.push(`${c.name} missing Secure`);
      if (!c.sameSite) flagIssues.push(`${c.name} missing SameSite`);
      else if (c.sameSite.toLowerCase() === "none" && !c.secure)
        flagIssues.push(`${c.name} SameSite=None without Secure`);
    }
    if (flagIssues.length) {
      pushFinding(finding({
        checkId: "auth.session.cookie-flags",
        title: "Session cookie flag gaps after login",
        cwe: "CWE-614", severity: "low", confidence: "probable",
        url: cleanUrl(loginUrl),
        evidence: `Post-login session cookie flags (account ${label}): ${flagIssues.join("; ")}. Values never stored.`,
        impact: "Missing HttpOnly/Secure/SameSite widen XSS theft, plaintext leakage and CSRF riding of the authenticated session.",
        remediation: "Set session cookies HttpOnly; Secure; SameSite=Lax (or Strict) with the narrowest Domain/Path that works.",
        bountyEligibility: "usually-out-of-scope",
      }));
    }
  }

  // 5. CSRF on state-changing forms: explicit transfer URL fetched with
  // Account A's session when available; otherwise crawl-discovered forms
  // are inspected with no extra requests. Forms are never submitted.
  let csrfDetails = [];
  const sessionCookiesForCsrf = primaryJar ? primaryJar.sessionCookies() : [];
  if (transferUrl) {
    const jar = primaryJar || new CookieJar();
    const steps = [];
    const get = await jarRequest(jar, steps, "transfer-page", transferUrl);
    if (get && !get.denied && !get.error) {
      const landed = await followRedirects(jar, steps, "transfer-page", get, transferUrl);
      const forms = parseHtmlForms(String(landed.res?.body || ""), landed.url);
      const assessed = csrfFormFindings(forms, {
        pageUrl: landed.url,
        sessionCookies: jar.sessionCookies().length
          ? jar.sessionCookies() : sessionCookiesForCsrf,
      });
      csrfDetails = assessed.details;
      for (const f of assessed.findings) pushFinding(f);
      negatives.push(...assessed.negatives);
      if (!csrfDetails.length)
        coverage.push(`CSRF check: no state-changing form found on ${pathOf(transferUrl)} (inspected, never submitted).`);
      const aResult = accountResults.find((r) => r.label === "A");
      if (aResult) aResult.steps.push(...steps);
    } else {
      coverage.push(`CSRF check: transfer page ${pathOf(transferUrl)} ` +
        `${get?.denied ? "denied by the scope gate" : "could not be fetched"}; form not inspected.`);
    }
  } else if (discoveredForms.length) {
    const assessed = csrfFormFindings(discoveredForms, {
      pageUrl: loginUrl, sessionCookies: sessionCookiesForCsrf,
    });
    csrfDetails = assessed.details;
    for (const f of assessed.findings) pushFinding(f);
    negatives.push(...assessed.negatives);
  }

  const anySuccess = accountResults.some((r) => r.success);
  const advanced = {
    enabled: true,
    loginPath: pathOf(loginUrl),
    protectedPath: protectedUrl ? pathOf(protectedUrl) : null,
    transferPath: transferUrl ? pathOf(transferUrl) : null,
    attempts, maxAttempts,
    stoppedReason,
    accounts: accountResults.map(({ steps, sessionTimeout, ...rest }) => ({
      ...rest, steps,
      ...(sessionTimeout ? { sessionTimeout: {
        longestSeconds: sessionTimeout.longestSeconds,
        longLived: sessionTimeout.longLived,
        hints: sessionTimeout.hints,
      } } : {}),
    })),
    csrf: { formsChecked: csrfDetails.length, details: csrfDetails,
      sameSite: weakestSameSite(sessionCookiesForCsrf) },
    session: {
      fixation,
      concurrentSession: "not tested: concurrent-session behaviour would need a second login as the same account, which the attempt cap forbids; verify manually with your test account.",
    },
    credentialsStored: false,
  };
  coverage.push(`Auth flow (opt-in): ${attempts} login attempt(s) (cap ${maxAttempts}, one per test account, never retried); ` +
    `${accountResults.filter((r) => r.success).length}/${accountResults.length} account(s) authenticated; ` +
    `MFA/CAPTCHA and lockout signals stop the flow for a manual step (never bypassed). ` +
    `Credentials, cookie values and CSRF token values are memory-only and appear nowhere in this report.`);
  return {
    advanced, findings, negatives, coverage, authHeadersByLabel, jarsByLabel,
    outcome: findings.length ? "finding"
      : anySuccess ? "clean" : "inconclusive",
  };
}
