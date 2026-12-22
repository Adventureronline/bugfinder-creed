import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 3B): logout that does NOT invalidate the
// session server-side. This is the one denylisted path the engine
// may touch, only when the user explicitly supplies it for the
// logout-invalidation check (documented in lib/tier2.js).
export function GET() {
  return new Response(labPage("Lab logout (vulnerable)",
    `<h1>Logged out (not really)</h1><p>Fake logout: session not invalidated.</p>`),
    { headers: LAB_HEADERS });
}
