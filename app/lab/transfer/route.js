import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
import { cookieValue, formFields } from "../../../lib/lab-auth.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 4B): state-changing transfer form with NO
// anti-CSRF token. Fake money only; POST records nothing durable.
export function GET(req) {
  if (cookieValue(req, "lab_session") !== "lab-fixed-session-id")
    return new Response(labPage("Lab transfer", `<h1>Login required</h1>`),
      { status: 401, headers: LAB_HEADERS });
  return new Response(labPage("Lab transfer (vulnerable)",
    `<h1>Fake transfer</h1><form method="post" action="/lab/transfer">` +
    `<label>Recipient <input name="recipient" type="text"></label>` +
    `<label>Amount <input name="amount" type="text"></label>` +
    `<button type="submit">Transfer</button></form>`),
    { headers: LAB_HEADERS });
}
export async function POST(req) {
  if (cookieValue(req, "lab_session") !== "lab-fixed-session-id")
    return new Response(labPage("Lab transfer", `<h1>Login required</h1>`),
      { status: 401, headers: LAB_HEADERS });
  await formFields(req); // parsed and discarded; nothing is transferred
  return new Response(labPage("Lab transfer (vulnerable)",
    `<h1>Fake transfer recorded</h1><p>No real money moved (lab fixture).</p>`),
    { headers: LAB_HEADERS });
}
