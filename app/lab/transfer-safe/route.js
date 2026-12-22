import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
import { labRandomToken, cookieValue, formFields } from "../../../lib/lab-auth.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 4B): transfer form with a strong anti-CSRF token
// bound to a cookie and validated server-side on POST.
export function GET(req) {
  const session = cookieValue(req, "lab_session_safe");
  if (!session || session.length < 16)
    return new Response(labPage("Lab transfer", `<h1>Login required</h1>`),
      { status: 401, headers: LAB_HEADERS });
  const csrf = labRandomToken(16);
  const headers = new Headers(LAB_HEADERS);
  headers.append("set-cookie",
    `lab_csrf=${csrf}; Path=/lab; Secure; HttpOnly; SameSite=Lax`);
  return new Response(labPage("Lab transfer (fixed)",
    `<h1>Fake transfer</h1><form method="post" action="/lab/transfer-safe">` +
    `<input type="hidden" name="csrf_token" value="${csrf}">` +
    `<label>Recipient <input name="recipient" type="text"></label>` +
    `<label>Amount <input name="amount" type="text"></label>` +
    `<button type="submit">Transfer</button></form>`),
    { headers });
}
export async function POST(req) {
  const session = cookieValue(req, "lab_session_safe");
  if (!session || session.length < 16)
    return new Response(labPage("Lab transfer", `<h1>Login required</h1>`),
      { status: 401, headers: LAB_HEADERS });
  const fields = await formFields(req);
  const csrfCookie = cookieValue(req, "lab_csrf");
  if (!csrfCookie || fields.get("csrf_token") !== csrfCookie)
    return new Response(labPage("Lab transfer (fixed)",
      `<h1>Fake transfer</h1><p>CSRF token missing or invalid.</p>`),
      { status: 403, headers: LAB_HEADERS });
  return new Response(labPage("Lab transfer (fixed)",
    `<h1>Fake transfer recorded</h1><p>No real money moved (lab fixture).</p>`),
    { headers: LAB_HEADERS });
}
