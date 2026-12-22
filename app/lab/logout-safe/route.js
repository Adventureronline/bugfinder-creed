import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
import { labRevokedUsers } from "../../../lib/lab-state.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 3B): logout that revokes the test session
// server-side (in-memory, per instance).
export function GET(req) {
  const user = req.headers.get("x-lab-user");
  if (user) labRevokedUsers.add(user);
  return new Response(labPage("Lab logout (fixed)",
    `<h1>Logged out</h1><p>Fake logout: session revoked server-side.</p>`),
    { headers: LAB_HEADERS });
}
