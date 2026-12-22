import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
import { cookieValue } from "../../../lib/lab-auth.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 4B): account page keyed on the fixed lab
// session cookie issued by /lab/login (same value before/after login).
export function GET(req) {
  if (cookieValue(req, "lab_session") !== "lab-fixed-session-id")
    return new Response(labPage("Lab account", `<h1>Login required</h1>`),
      { status: 401, headers: LAB_HEADERS });
  return new Response(labPage("Lab account (vulnerable)",
    `<h1>Fake account page</h1><p>Welcome to the fake lab account. ` +
    `<a href="/lab/transfer">Transfer</a> <a href="/lab/authz/1">My object</a> <a href="/lab/logout">Log out</a></p>`),
    { headers: LAB_HEADERS });
}
