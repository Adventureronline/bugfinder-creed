import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 3B): server-side fetch of a user-supplied
// URL (blind SSRF shape). HARD RESTRICTION so the public lab is not
// an open SSRF proxy: only this deployment's own canary endpoint
// (/api/canary/<signed-token> on the same origin) is ever fetched;
// everything else is refused. That still proves the blind-SSRF
// canary flow end-to-end.
export async function GET(req) {
  const target = new URL(req.url).searchParams.get("url") || "";
  let parsed;
  try { parsed = new URL(target); } catch {
    return new Response(labPage("Lab fetch", `<h1>Bad URL</h1>`),
      { status: 400, headers: LAB_HEADERS });
  }
  const sameOrigin = parsed.origin === new URL(req.url).origin;
  if (!sameOrigin || !/^\/api\/canary\/[a-f0-9]{32}\.\d{10}\.[a-f0-9]{32}$/.test(parsed.pathname))
    return new Response(labPage("Lab fetch (restricted)",
      `<h1>Refused</h1><p>Lab fixture only fetches this deployment's own signed canary URLs.</p>`),
      { status: 403, headers: LAB_HEADERS });
  const res = await fetch(parsed.toString(), { signal: AbortSignal.timeout(8000) })
    .catch(() => null);
  return new Response(labPage("Lab fetch (vulnerable)",
    `<h1>Fetched</h1><p>Server fetched the supplied URL; upstream status ${res ? res.status : "error"}. Response body is not shown (blind).</p>`),
    { headers: LAB_HEADERS });
}
