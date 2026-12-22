import { LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin: open redirect to any next= URL.
export function GET(req) {
  const next = new URL(req.url).searchParams.get("next") || "/lab";
  return new Response(null, { status: 302, headers: { ...LAB_HEADERS, location: next } });
}
