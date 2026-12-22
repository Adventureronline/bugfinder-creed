import { LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// FIXED twin: allowlist — only same-site relative paths.
export function GET(req) {
  const next = new URL(req.url).searchParams.get("next") || "/lab";
  const safe = next.startsWith("/") && !next.startsWith("//") ? next : "/lab";
  return new Response(null, { status: 302, headers: { ...LAB_HEADERS, location: safe } });
}
