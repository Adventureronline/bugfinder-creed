// Phase 4B lab auth fixtures: fake test accounts only. The credentials
// are documented on the /lab page (and only there) so the auth-flow
// check can be proven end-to-end on our own verified host. No real
// users, no real data, no durable state: session validity is encoded
// in the fake cookie shapes themselves.
import { randomBytes } from "node:crypto";

export const LAB_USERS = {
  alice: "lab-alice-pass",
  bob: "lab-bob-pass",
};

export function labCredentialsOk(username, password) {
  return typeof username === "string" &&
    Object.prototype.hasOwnProperty.call(LAB_USERS, username) &&
    LAB_USERS[username] === password;
}

export function labRandomToken(bytes = 16) {
  return randomBytes(bytes).toString("hex");
}

export function cookieValue(req, name) {
  const header = req.headers.get("cookie") || "";
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    if (part.slice(0, eq).trim() === name)
      return part.slice(eq + 1).trim();
  }
  return null;
}

export async function formFields(req) {
  const text = await req.text();
  return new URLSearchParams(text);
}
