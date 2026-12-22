// Phase 7B lab twins: deliberately vulnerable vs safe fixtures for
// every audit family, grouped under /lab/audit7b/<case> and
// /lab/audit7b-safe/<case>. Fake data only; in-memory state keyed
// by canary identity (per-instance on serverless — documented).
// Nothing here touches real files, mail, accounts or shells: the
// "traversal" file is a marker string, the "command" echo is string
// formatting, the reset link is returned in-response, never emailed.
const json = (obj, status = 200, headers = {}) => new Response(
  JSON.stringify(obj), { status,
    headers: { "content-type": "application/json", ...headers } });
const html = (body, headers = {}) => new Response(
  `<!doctype html><html><body>${body}</body></html>`,
  { headers: { "content-type": "text/html", ...headers } });

const protoStore = new Map(); // safe: isolated; vuln: shared object
const vulnProto = {};
const rateCounts = new Map();

async function bodyJson(req) {
  try { return await req.json(); } catch { return {}; }
}

export async function handleLabAudit7b(req, caseName, { safe = false } = {}) {
  const u = new URL(req.url);
  const name = String(caseName || "").replace(/^\/+|\/+$/g, "");

  if (name === "file") {
    const file = u.searchParams.get("file") || "";
    if (safe && (file.includes("..") || file.includes("%00") ||
        file.includes("\0")))
      return json({ error: "invalid file" }, 400);
    if (!safe && /robots\.txt/.test(file) &&
        (file.includes("..") || file.includes("%2f") ||
         file.includes("%00") || file.includes("\0")))
      return new Response("User-agent: *\n# bfc-lab-file marker\n",
        { headers: { "content-type": "text/plain" } });
    if (file === "welcome.txt")
      return new Response("welcome to the lab\n",
        { headers: { "content-type": "text/plain" } });
    return json({ error: "not found" }, 404);
  }

  if (name === "login-json") {
    const body = await bodyJson(req);
    const v = body.username;
    if (safe) {
      if (typeof v !== "string") return json({ error: "invalid" }, 400);
      return json({ error: "invalid credentials" }, 401);
    }
    if (v && typeof v === "object" && "$ne" in v)
      return json({ authenticated: "yes", token: "lab-fake-token",
        welcome: "lab admin" });
    if (typeof v === "string") {
      const echo = v.match(/(?:;|\$\()\s*echo\s+([A-Za-z0-9]+)/);
      if (echo) return json({ output: echo[1] });
      if (v.includes("*)("))
        return json({ error: "LDAP search filter error: invalid DN" }, 500);
      if (v.includes("' or '"))
        return json({ error: "XPath invalid expression" }, 500);
    }
    return json({ error: "invalid credentials" }, 401);
  }

  if (name === "host") {
    const xfh = req.headers.get("x-forwarded-host");
    const host = safe ? "lab.example.com" : (xfh || "lab.example.com");
    return html(`<a href="https://${host}/account">account</a>`);
  }
  if (name === "reset-link") {
    await bodyJson(req);
    const xfh = req.headers.get("x-forwarded-host");
    const host = safe ? "lab.example.com" : (xfh || "lab.example.com");
    return json({ resetLink: `https://${host}/reset?token=lab-fake`,
      note: "lab only: link returned in-response, no email sent" });
  }

  if (name === "account" || name === "account.css") {
    if (safe && name.endsWith(".css")) return json({ error: "not found" }, 404);
    const headers = safe
      ? { "cache-control": "private, no-store" }
      : { "cache-control": "public, max-age=300" };
    return html("<h1>Lab account</h1><p>balance: fake</p>", headers);
  }

  if (name === "oauth/authorize") {
    const redirect = u.searchParams.get("redirect_uri") || "";
    if (!safe && redirect)
      return new Response(null, { status: 302,
        headers: { location: `${redirect}?code=lab-fake-code` } });
    if (safe && redirect && !redirect.startsWith("https://lab.example.com/"))
      return json({ error: "redirect_uri not registered" }, 400);
    return html("<h1>Lab authorize</h1>");
  }
  if (name === "oauth/discovery") {
    return json(safe
      ? { issuer: "https://lab.example.com",
          code_challenge_methods_supported: ["S256"],
          grant_types_supported: ["authorization_code"],
          response_types_supported: ["code"] }
      : { issuer: "https://lab.example.com",
          code_challenge_methods_supported: ["plain"],
          grant_types_supported: ["authorization_code", "password"],
          response_types_supported: ["code", "token"] });
  }

  if (name === "reset-confirm") {
    const token = u.searchParams.get("token") || "";
    if (!safe && token)
      return json({ authenticated: "yes", welcome: "password reset ok" });
    return json({ error: "token invalid or expired" }, 400);
  }

  if (name === "profile") {
    const body = await bodyJson(req);
    if (safe) return json({ id: 1, name: body.name || "lab user",
      role: "user" });
    return json({ id: 1, name: body.name || "lab user",
      role: body.role || "user", isAdmin: body.isAdmin === true,
      passwordHash: "lab-fake-hash", internalNotes: "lab fake" });
  }
  if (name === "admin") {
    if (safe && !req.headers.get("x-lab-user"))
      return json({ error: "unauthorized" }, 401);
    return json({ adminPanel: true, users: ["lab-alice", "lab-bob"] });
  }

  if (name === "merge") {
    if (req.method === "POST") {
      const body = await bodyJson(req);
      const polluted = Object.getOwnPropertyDescriptor(body, "__proto__")?.value || {};
      if (safe) {
        for (const [k, v] of Object.entries(polluted))
          protoStore.set(`safe:${k}`, v); // isolated, never read back
        return json({ merged: true });
      }
      Object.assign(vulnProto, polluted);
      return json({ merged: true });
    }
    return json(safe ? { settings: {} } : { settings: { ...vulnProto } });
  }

  if (name === "echo-param") {
    const values = u.searchParams.getAll("q");
    if (safe) return html(`<p>${values[0] || ""}</p>`);
    return html(`<p>${values.join(" | ")}</p>`);
  }

  if (name === "sensitive-login") {
    const body = await bodyJson(req);
    const key = `${safe ? "safe" : "vuln"}:${body.username || "?"}`;
    const n = (rateCounts.get(key) || 0) + 1;
    rateCounts.set(key, n);
    if (safe && n > 3)
      return json({ error: "too many attempts, locked" },
        429, { "retry-after": "60" });
    return json({ error: "invalid credentials" }, 401);
  }

  if (name === "frame") {
    return html("<h1>Lab frameable page</h1><button>transfer</button>",
      safe ? { "content-security-policy": "frame-ancestors 'self'",
               "x-frame-options": "SAMEORIGIN" }
           : { "content-security-policy": "frame-ancestors *" });
  }
  if (name === "sri") {
    return html(safe
      ? `<script src="https://cdn.example.invalid/lib.js" integrity="sha384-labfake" crossorigin="anonymous"></script>`
      : `<script src="https://cdn.example.invalid/lib.js"></script>`);
  }

  return json({ error: "unknown lab audit7b case", case: name }, 404);
}
