import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
import { labCredentialsOk, formFields } from "../../../lib/lab-auth.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 4B): login form with NO anti-CSRF token, and
// the pre-login session id is kept after authentication (fixation),
// scoped Path=/, SameSite=None, no HttpOnly, 30-day lifetime.
// Fake test accounts only (documented on /lab).
const SESSION_COOKIE =
  "lab_session=lab-fixed-session-id; Path=/; Secure; SameSite=None; Max-Age=2592000";
export function GET() {
  return new Response(labPage("Lab login (vulnerable)",
    `<h1>Lab login</h1><form method="post" action="/lab/login">` +
    `<label>Username <input name="username" type="text" autocomplete="username"></label>` +
    `<label>Password <input name="password" type="password" autocomplete="current-password"></label>` +
    `<button type="submit">Log in</button></form>`),
    { headers: { ...LAB_HEADERS, "set-cookie": SESSION_COOKIE } });
}
export async function POST(req) {
  const fields = await formFields(req);
  if (!labCredentialsOk(fields.get("username"), fields.get("password")))
    return new Response(labPage("Lab login (vulnerable)",
      `<h1>Lab login</h1><p>Invalid credentials.</p>` +
      `<form method="post" action="/lab/login">` +
      `<input name="username" type="text"><input name="password" type="password">` +
      `<button type="submit">Log in</button></form>`),
      { status: 401, headers: { ...LAB_HEADERS, "set-cookie": SESSION_COOKIE } });
  return new Response(null, {
    status: 302,
    headers: { ...LAB_HEADERS, location: "/lab/account",
      "set-cookie": SESSION_COOKIE },
  });
}
