import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
import { labRevokedUsers } from "../../../lib/lab-state.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 3B): protected page that honours server-side
// revocation recorded by /lab/logout-safe.
export function GET(req) {
  const user = req.headers.get("x-lab-user");
  if (!user || labRevokedUsers.has(user))
    return new Response(labPage("Lab protected (fixed)", `<h1>Login required</h1>`),
      { status: 401, headers: LAB_HEADERS });
  return new Response(labPage("Lab protected (fixed)",
    `<h1>Fake account page for ${user}</h1><p>Fake private lab content, identical on every fetch.</p>`),
    { headers: LAB_HEADERS });
}
