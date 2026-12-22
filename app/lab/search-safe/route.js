import { labPage, escapeHtml, LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// FIXED twin: reflects q HTML-escaped.
export function GET(req) {
  const q = new URL(req.url).searchParams.get("q") || "";
  return new Response(labPage("Lab search (fixed)",
    `<h1>Lab search (fixed)</h1><form method="get" action="/lab/search-safe"><input name="q" value=""><button>Search</button></form><p>Results for: ${escapeHtml(q)}</p><p>No fake results found.</p>`),
    { headers: LAB_HEADERS });
}
