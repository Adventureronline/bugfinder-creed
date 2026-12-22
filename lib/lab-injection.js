// Phase 6A lab fixtures: upload / SSTI render / XXE twins.
//
// Upload: vulnerable twin accepts any filename shape, stores it under
// the client-chosen name in memory, serves it back INLINE (SVG as
// image/svg+xml, double-extension as text/html — the sniffing shape),
// and exposes a directory listing. Safe twin allowlists a single
// .txt extension, stores under a random name, serves as attachment
// with nosniff, and refuses listing. Content is never executed by
// either twin; stored bytes are only echoed back.
//
// Render: vulnerable twin evaluates {{a*b}} / ${a*b} / #{a*b} and
// Jinja-like {{7*'7'}} string repetition in the `name` parameter
// (arithmetic only — no object access exists to reach). Safe twin
// HTML-escapes the literal value.
//
// XML: vulnerable twin expands a single internal entity and, for an
// external entity, fetches ONLY this deployment's own signed canary
// URLs (/api/canary/... on the same origin) — never file:// or any
// other host, so it is not an open XXE/SSRF proxy. Safe twin rejects
// DOCTYPE outright.
//
// State is in-memory and per-instance/ephemeral (serverless caveat as
// with the other lab fixtures): hosted twins are a demonstration,
// mock/local behaviour is the proof. Fake data only.
import { randomBytes } from "node:crypto";
import { LAB_HEADERS, labPage, escapeHtml } from "./lab.js";

const uploads = new Map(); // `${twin}|${storedName}` -> {content, contentType, original}
const MAX_UPLOADS_STORED = 100;

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status, headers: { ...LAB_HEADERS, "content-type": "application/json" },
  });
}

// --- upload twins -------------------------------------------------------
export async function handleLabUpload(req, { safe = false } = {}) {
  const twin = safe ? "upload-safe" : "upload";
  const url = new URL(req.url);
  if (req.method === "GET" && url.searchParams.has("file")) {
    const name = url.searchParams.get("file") || "";
    const entry = uploads.get(`${twin}|${name}`);
    if (!entry) return json({ ok: false, error: "no such lab upload" }, 404);
    if (safe) {
      return new Response(entry.content, { status: 200, headers: {
        ...LAB_HEADERS, "content-type": "text/plain; charset=utf-8",
        "content-disposition": `attachment; filename="${name}"`,
        "x-content-type-options": "nosniff",
      } });
    }
    // Vulnerable serving: type derived from filename shape, inline,
    // no nosniff — SVG renders as SVG, double-extension as HTML.
    const type = /\.svg$/i.test(name) ? "image/svg+xml"
      : /\.php\.txt$/i.test(name) || /%00/i.test(name) ? "text/html; charset=utf-8"
      : "text/plain; charset=utf-8";
    return new Response(entry.content, { status: 200, headers: {
      ...LAB_HEADERS, "content-type": type,
    } });
  }
  if (req.method === "GET" && url.searchParams.has("list")) {
    if (safe) return json({ ok: false, error: "listing disabled (lab fixture)" }, 403);
    const names = [...uploads.keys()]
      .filter((k) => k.startsWith(`${twin}|`))
      .map((k) => k.slice(twin.length + 1));
    return new Response(
      `<!doctype html><html><head><title>Index of /lab/upload/</title></head><body>` +
      `<h1>Index of /lab/upload/</h1><ul>` +
      names.map((n) => `<li><a href="/lab/upload?file=${encodeURIComponent(n)}">${escapeHtml(n)}</a></li>`).join("") +
      `</ul></body></html>`,
      { headers: { ...LAB_HEADERS, "content-type": "text/html" } });
  }
  if (req.method === "GET") {
    return new Response(labPage(`Lab ${twin}`,
      `<h1>Lab file upload${safe ? " (safe twin)" : " (vulnerable twin)"}</h1>` +
      `<p>POST multipart with a file field (any field name; the Phase 6A ` +
      `check uses <span class="mono">file</span>). ` +
      (safe
        ? "This twin allowlists a single .txt extension, stores under a random name, serves as attachment with nosniff, and refuses directory listing."
        : "This twin accepts any filename shape (double extensions, %00 names, SVG), stores under the client-chosen name, serves inline, and lists the upload directory at <span class=\"mono\">?list=1</span>.") +
      `</p><p>Fake data only; stored content is echoed, never executed. ` +
      `In-memory, per-instance state.</p>`),
      { headers: { ...LAB_HEADERS, "content-type": "text/html" } });
  }
  if (req.method !== "POST")
    return json({ ok: false, error: "method not allowed (lab fixture)" }, 405);
  let file = null;
  try {
    const form = await req.formData();
    for (const value of form.values())
      if (value && typeof value === "object" && typeof value.name === "string") {
        file = value; break;
      }
  } catch { /* not multipart */ }
  if (!file) return json({ ok: false, error: "no file part (lab fixture)" }, 400);
  const filename = String(file.name || "unnamed").slice(0, 200);
  const content = (await file.text().catch(() => "")).slice(0, 64 * 1024);
  if (safe) {
    // Single .txt extension only: double extensions, %00 shapes and
    // SVG are all refused; stored name is random, never client-chosen.
    if (!/^[^.]+\.txt$/i.test(filename) || filename.includes("%"))
      return json({ ok: false, error: "file type not allowed (lab fixture)" }, 400);
    const storedName = `${randomBytes(12).toString("hex")}.txt`;
    uploads.set(`${twin}|${storedName}`,
      { content, contentType: "text/plain", original: filename });
    while (uploads.size > MAX_UPLOADS_STORED)
      uploads.delete(uploads.keys().next().value);
    return json({ ok: true, uploaded: true,
      url: `/lab/upload-safe?file=${storedName}` });
  }
  uploads.set(`${twin}|${filename}`,
    { content, contentType: file.type || "", original: filename });
  while (uploads.size > MAX_UPLOADS_STORED)
    uploads.delete(uploads.keys().next().value);
  return json({ ok: true, uploaded: true,
    url: `/lab/upload?file=${encodeURIComponent(filename)}` });
}

// --- SSTI render twins ----------------------------------------------------
function evalTemplateShapes(value) {
  let out = String(value);
  // Jinja-like string repetition first: {{7*'7'}} -> 7777777.
  out = out.replace(/\{\{\s*(\d+)\s*\*\s*'([^']*)'\s*\}\}/g,
    (_, n, s) => s.repeat(Math.min(Number(n), 20)));
  const arith = (_, a, b) => String(Number(a) * Number(b));
  out = out.replace(/\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}/g, arith);
  out = out.replace(/\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}/g, arith);
  out = out.replace(/#\{\s*(\d+)\s*\*\s*(\d+)\s*\}/g, arith);
  return out;
}

export function handleLabRender(req, { safe = false } = {}) {
  const twin = safe ? "render-safe" : "render";
  const url = new URL(req.url);
  const name = url.searchParams.get("name");
  if (name === null) {
    return new Response(labPage(`Lab ${twin}`,
      `<h1>Lab template render${safe ? " (safe twin)" : " (vulnerable twin)"}</h1>` +
      `<p>GET with <span class="mono">?name=</span>. ` +
      (safe
        ? "This twin HTML-escapes the value; template syntax stays literal."
        : "This twin evaluates template arithmetic in the value: <span class=\"mono\">{{7*7}}</span>, <span class=\"mono\">\${7*7}</span>, <span class=\"mono\">#{7*7}</span> render 49, and <span class=\"mono\">{{7*'7'}}</span> renders string repetition (Jinja-like). Arithmetic only — no object access exists.") +
      `</p>`),
      { headers: { ...LAB_HEADERS, "content-type": "text/html" } });
  }
  const rendered = safe ? escapeHtml(name) : evalTemplateShapes(name);
  return new Response(labPage(`Lab ${twin}`,
    `<h1>Hello ${rendered}</h1>`),
    { headers: { ...LAB_HEADERS, "content-type": "text/html" } });
}

// --- XXE twins --------------------------------------------------------------
export async function handleLabXml(req, { safe = false } = {}) {
  const twin = safe ? "xml-safe" : "xml";
  if (req.method === "GET") {
    return new Response(labPage(`Lab ${twin}`,
      `<h1>Lab XML parser${safe ? " (safe twin)" : " (vulnerable twin)"}</h1>` +
      `<p>POST an XML body. ` +
      (safe
        ? "This twin rejects DOCTYPE outright; entities are never expanded."
        : "This twin expands a single internal entity, and for an external entity fetches ONLY this deployment's own signed canary URLs (<span class=\"mono\">/api/canary/…</span> on this origin) — never file:// or other hosts.") +
      `</p>`),
      { headers: { ...LAB_HEADERS, "content-type": "text/html" } });
  }
  if (req.method !== "POST")
    return json({ ok: false, error: "method not allowed (lab fixture)" }, 405);
  const text = (await req.text().catch(() => "")).slice(0, 64 * 1024);
  if (safe) {
    if (/<!DOCTYPE/i.test(text))
      return json({ ok: false, error: "DOCTYPE not allowed (lab fixture)" }, 400);
    const value = text.match(/<value>([\s\S]*?)<\/value>/i)?.[1] ?? "";
    return json({ ok: true, value: value.replace(/&[A-Za-z_][\w.-]*;/g, "") });
  }
  // Vulnerable: single internal entity expansion.
  let value = text.match(/<value>([\s\S]*?)<\/value>/i)?.[1] ?? "";
  const internal = text.match(
    /<!ENTITY\s+([A-Za-z_][\w.-]*)\s+"([^"]*)"\s*>/i);
  if (internal)
    value = value.split(`&${internal[1]};`).join(internal[2]);
  // External entity: fetch ONLY our own canary endpoint, same origin.
  const external = text.match(
    /<!ENTITY\s+([A-Za-z_][\w.-]*)\s+SYSTEM\s+"([^"]+)"\s*>/i);
  if (external) {
    try {
      const target = new URL(external[2]);
      const self = new URL(req.url);
      if (target.origin === self.origin &&
          target.pathname.startsWith("/api/canary/")) {
        const res = await fetch(target, {
          signal: AbortSignal.timeout(5000) }).catch(() => null);
        const fetched = res ? (await res.text().catch(() => "")).slice(0, 200) : "";
        value = value.split(`&${external[1]};`).join(fetched);
      } else {
        value = value.split(`&${external[1]};`).join("");
      }
    } catch {
      value = value.split(`&${external[1]};`).join("");
    }
  }
  return json({ ok: true, value });
}
