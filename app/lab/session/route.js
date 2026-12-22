import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 3B): session cookie scoped to the parent
// domain (vercel.app) and Path=/ — every sibling subdomain receives
// and can set it. Fake value only.
export function GET() {
  return new Response(labPage("Lab session (vulnerable)",
    `<h1>Lab session</h1><p>Fake session cookie set with broad scope.</p>`),
    { headers: { ...LAB_HEADERS,
      "set-cookie": "lab_session=fake-lab-value; Domain=vercel.app; Path=/; Secure; HttpOnly; SameSite=Lax" } });
}
