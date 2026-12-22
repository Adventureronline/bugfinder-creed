import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin: reflects q unescaped (reflected XSS fixture).
export function GET(req) {
  const q = new URL(req.url).searchParams.get("q") || "";
  return new Response(labPage("Lab search (vulnerable)",
    `<h1>Lab search</h1><form method="get" action="/lab/search"><input name="q" value=""><button>Search</button></form><p>Results for: ${q}</p><p>No fake results found.</p>`),
    { headers: LAB_HEADERS });
}
