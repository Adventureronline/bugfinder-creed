import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
import { cookieValue } from "../../../lib/lab-auth.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 4B): account page for the rotated safe session.
export function GET(req) {
  const session = cookieValue(req, "lab_session_safe");
  if (!session || session.length < 16)
    return new Response(labPage("Lab account", `<h1>Login required</h1>`),
      { status: 401, headers: LAB_HEADERS });
  return new Response(labPage("Lab account (fixed)",
    `<h1>Fake account page</h1><p>Welcome to the fake lab account. ` +
    `<a href="/lab/transfer-safe">Transfer</a> <a href="/lab/authz-safe/1">My object</a> <a href="/lab/logout-safe">Log out</a></p>`),
    { headers: LAB_HEADERS });
}
