// JWT analyzer — pure, dependency-free, runs entirely client-side in the
// browser (app/jwt) and in Node tests. The token is never sent anywhere:
// no fetch, no storage. Analysis is structural only; a signature cannot be
// verified without the issuer's key, and this module never claims otherwise.

function b64urlToBytes(seg) {
  const s = String(seg).replace(/-/g, "+").replace(/_/g, "/");
  const padded = s + "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(padded); // throws on invalid base64
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}
function b64urlToJson(seg) {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(seg)));
}
export function b64urlEncode(obj) {
  const bytes = new TextEncoder().encode(typeof obj === "string" ? obj : JSON.stringify(obj));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const SENSITIVE_CLAIMS = ["password", "passwd", "secret", "ssn", "credit_card", "card_number", "cvv", "pin", "private_key", "api_key", "access_token", "refresh_token"];
const LIFETIME_WARN_SEC = 30 * 24 * 3600;      // > 30 days
const LIFETIME_HIGH_SEC = 365 * 24 * 3600;     // > 1 year

// Returns { ok, error?, header, payload, signatureBytes, issues[] } where
// each issue is { id, severity: high|medium|low|info, title, detail }.
export function analyzeJwt(token, nowSec = Math.floor(Date.now() / 1000)) {
  const raw = String(token || "").trim();
  if (!raw) return { ok: false, error: "Paste a JWT to analyze.", issues: [] };
  const parts = raw.split(".");
  if (parts.length !== 3) return { ok: false, error: `Expected 3 dot-separated segments (header.payload.signature), found ${parts.length}.`, issues: [] };
  let header, payload, signatureBytes = 0;
  try { header = b64urlToJson(parts[0]); } catch { return { ok: false, error: "Header segment is not valid base64url JSON.", issues: [] }; }
  try { payload = b64urlToJson(parts[1]); } catch { return { ok: false, error: "Payload segment is not valid base64url JSON.", issues: [] }; }
  try { signatureBytes = parts[2] ? b64urlToBytes(parts[2]).length : 0; } catch { signatureBytes = -1; }

  const issues = [];
  const add = (id, severity, title, detail) => issues.push({ id, severity, title, detail });
  const alg = String(header.alg || "");

  if (!alg) add("alg-missing", "high", "No alg in header", "A token without an alg value must be rejected by verifiers; some libraries default unsafely.");
  else if (alg.toLowerCase() === "none") add("alg-none", "high", "alg=none — unsigned token", "Anyone can forge this token. Verifiers must reject alg=none outright; if this token is accepted anywhere, authentication is bypassable.");
  else if (/^HS(256|384|512)$/i.test(alg)) add("alg-hmac", "info", `${alg} (HMAC symmetric)`, "Security depends entirely on secret strength and secrecy. Weak/guessable secrets are crackable offline from a single token; RS256/ES256 avoid sharing a signing secret with verifiers.");
  else if (/^RS(256|384|512)|^PS(256|384|512)|^ES(256|384|512)|^EdDSA$/i.test(alg)) add("alg-asymmetric", "info", `${alg} (asymmetric)`, "Sound algorithm family. Risk shifts to key management and verifier configuration (e.g. RS256→HS256 confusion if the public key is accepted as an HMAC secret).");
  else add("alg-unknown", "medium", `Unusual alg "${alg}"`, "Non-standard algorithm values are a classic verifier-confusion vector; confirm the verifier allowlists exactly the expected alg.");

  if (alg.toLowerCase() !== "none" && signatureBytes === 0)
    add("sig-empty", "high", "Empty signature segment", "Header claims a signing algorithm but the signature is empty — must be rejected.");
  if (signatureBytes === -1)
    add("sig-invalid", "medium", "Signature is not valid base64url", "Malformed signature segment; a strict verifier rejects this.");

  // Header injection surfaces.
  if (header.kid !== undefined) {
    const kid = String(header.kid);
    if (/(\.\.|[/\\]|['";]|--|union|select|\x00)/i.test(kid))
      add("kid-injection", "high", "kid header looks like an injection attempt", `kid=${JSON.stringify(kid)} contains path/SQL metacharacters — the classic kid directory-traversal / SQL-injection pattern.`);
    else add("kid-present", "low", "kid header present", "kid selects the verification key; verifiers must treat it as an opaque id from a fixed allowlist, never as a file path or query fragment.");
  }
  if (header.jku || header.x5u)
    add("jku-x5u", "high", "jku/x5u header points at a key URL", `Token carries its own key location (${header.jku ? `jku=${header.jku}` : `x5u=${header.x5u}`}). If the verifier fetches it without a strict host allowlist, an attacker supplies their own key and forges tokens.`);
  if (header.jwk)
    add("jwk-embedded", "high", "Embedded jwk header", "Token embeds its own public key; verifiers that trust it accept self-signed forgeries.");
  if (header.x5c)
    add("x5c-embedded", "medium", "Embedded x5c certificate chain", "Verifier must chain-validate x5c to a trusted root; trusting the embedded cert directly allows self-signed forgeries.");
  if (header.typ && String(header.typ).toUpperCase() !== "JWT")
    add("typ-unusual", "low", `typ is "${header.typ}", not "JWT"`, "Unusual typ values can confuse multi-token-type verifiers; explicit typ checking prevents cross-protocol confusion.");

  // Temporal claims.
  const { exp, iat, nbf } = payload;
  if (exp === undefined) add("exp-missing", "medium", "No exp (expiry) claim", "Token never expires; a leaked copy is valid forever unless revoked server-side.");
  else if (typeof exp !== "number") add("exp-type", "medium", "exp is not a number", "Non-numeric exp may be ignored or misparsed by verifiers.");
  else {
    if (exp < nowSec) add("exp-expired", "info", "Token is expired", `exp ${new Date(exp * 1000).toISOString()} is in the past; a correct verifier rejects it.`);
    const lifetime = typeof iat === "number" ? exp - iat : exp - nowSec;
    if (lifetime > LIFETIME_HIGH_SEC) add("lifetime-very-long", "medium", "Lifetime over 1 year", `Valid for ~${Math.round(lifetime / 86400)} days. Long-lived tokens magnify leak impact; prefer short access tokens + refresh rotation.`);
    else if (lifetime > LIFETIME_WARN_SEC) add("lifetime-long", "low", "Lifetime over 30 days", `Valid for ~${Math.round(lifetime / 86400)} days; consider shorter access-token lifetimes.`);
  }
  if (typeof nbf === "number" && nbf > nowSec) add("nbf-future", "info", "nbf is in the future", "Token is not yet valid; verifiers should reject it until nbf.");
  if (typeof iat === "number" && iat > nowSec + 300) add("iat-future", "low", "iat is in the future", "Issued-at ahead of now suggests clock skew or a forged/manipulated token.");

  // Claim hygiene.
  const keys = Object.keys(payload);
  const sensitive = keys.filter((k) => SENSITIVE_CLAIMS.includes(k.toLowerCase()));
  if (sensitive.length) add("sensitive-claims", "high", `Sensitive data in payload: ${sensitive.join(", ")}`, "JWT payloads are base64, not encryption — anyone holding the token reads these values.");
  const pii = keys.filter((k) => ["email", "phone", "address", "date_of_birth", "dob"].includes(k.toLowerCase()));
  if (pii.length) add("pii-claims", "low", `Personal data in payload: ${pii.join(", ")}`, "Readable by any token holder and often logged; keep PII server-side where possible.");
  if (!payload.sub && !payload.iss) add("no-sub-iss", "low", "No sub or iss claim", "Missing subject/issuer makes audience/issuer validation and revocation harder.");
  if (payload.admin === true || payload.is_admin === true || payload.role === "admin")
    add("privilege-claim", "info", "Privilege claim present (admin/role)", "Authorization rests on this claim — signature verification quality is therefore critical; never trust it from an unverified token.");

  return { ok: true, header, payload, signatureBytes, issues };
}

// Locally generated sample tokens for the UI (fake data, unsigned/hmac-shaped).
export function sampleTokens(nowSec = Math.floor(Date.now() / 1000)) {
  const mk = (header, payload, sig = "c2lnbmF0dXJl") => `${b64urlEncode(header)}.${b64urlEncode(payload)}.${sig}`;
  return [
    { label: "alg=none forgery", token: mk({ alg: "none", typ: "JWT" }, { sub: "123", admin: true, exp: nowSec + 3600 }, "") },
    { label: "Long-lived, no expiry hygiene", token: mk({ alg: "HS256", typ: "JWT" }, { sub: "user-42", email: "a@example.com", iat: nowSec - 86400, exp: nowSec + 400 * 86400 }) },
    { label: "kid traversal attempt", token: mk({ alg: "HS256", typ: "JWT", kid: "../../dev/null" }, { sub: "123", exp: nowSec + 3600 }) },
    { label: "Reasonable RS256", token: mk({ alg: "RS256", typ: "JWT", kid: "key-2026-01" }, { sub: "user-42", iss: "https://issuer.example", iat: nowSec - 60, exp: nowSec + 900 }) },
  ];
}
