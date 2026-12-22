import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 3B): host-only session cookie scoped to /lab.
export function GET() {
  return new Response(labPage("Lab session (fixed)",
    `<h1>Lab session (fixed)</h1><p>Fake session cookie set host-only, Path=/lab.</p>`),
    { headers: { ...LAB_HEADERS,
      "set-cookie": "lab_session=fake-lab-value; Path=/lab; Secure; HttpOnly; SameSite=Lax" } });
}
