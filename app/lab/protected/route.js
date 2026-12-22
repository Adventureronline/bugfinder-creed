import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 3B): protected page keyed only on the
// x-lab-user test header; /lab/logout never invalidates it.
export function GET(req) {
  const user = req.headers.get("x-lab-user");
  if (!user)
    return new Response(labPage("Lab protected", `<h1>Login required</h1>`),
      { status: 401, headers: LAB_HEADERS });
  return new Response(labPage("Lab protected (vulnerable)",
    `<h1>Fake account page for ${user}</h1><p>Fake private lab content, identical on every fetch.</p>`),
    { headers: LAB_HEADERS });
}
