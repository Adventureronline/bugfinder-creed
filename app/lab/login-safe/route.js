import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
import { labCredentialsOk, labRandomToken, cookieValue, formFields }
  from "../../../lib/lab-auth.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 4B): anti-CSRF token bound to a cookie, session id
// rotated on login, HttpOnly + Secure + SameSite=Lax, Path=/lab,
// browser-session lifetime. Fake test accounts only (see /lab).
export function GET() {
  const csrf = labRandomToken(16);
  const preSession = labRandomToken(16);
  const headers = new Headers(LAB_HEADERS);
  headers.append("set-cookie",
    `lab_session_safe=${preSession}; Path=/lab; Secure; HttpOnly; SameSite=Lax`);
  headers.append("set-cookie",
    `lab_csrf=${csrf}; Path=/lab; Secure; HttpOnly; SameSite=Lax`);
  return new Response(labPage("Lab login (fixed)",
    `<h1>Lab login</h1><form method="post" action="/lab/login-safe">` +
    `<input type="hidden" name="csrf_token" value="${csrf}">` +
    `<label>Username <input name="username" type="text" autocomplete="username"></label>` +
    `<label>Password <input name="password" type="password" autocomplete="current-password"></label>` +
    `<button type="submit">Log in</button></form>`),
    { headers });
}
export async function POST(req) {
  const fields = await formFields(req);
  const csrfCookie = cookieValue(req, "lab_csrf");
  if (!csrfCookie || fields.get("csrf_token") !== csrfCookie)
    return new Response(labPage("Lab login (fixed)",
      `<h1>Lab login</h1><p>CSRF token missing or invalid.</p>`),
      { status: 403, headers: LAB_HEADERS });
  if (!labCredentialsOk(fields.get("username"), fields.get("password")))
    return new Response(labPage("Lab login (fixed)",
      `<h1>Lab login</h1><p>Invalid credentials.</p>`),
      { status: 401, headers: LAB_HEADERS });
  const rotated = labRandomToken(16);
  return new Response(null, {
    status: 302,
    headers: { ...LAB_HEADERS, location: "/lab/account-safe",
      "set-cookie": `lab_session_safe=${rotated}; Path=/lab; Secure; HttpOnly; SameSite=Lax` },
  });
}
