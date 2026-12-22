import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// FIXED twin: parameterized behaviour — id is treated as an opaque value;
// quotes/boolean text simply match no row, no error, no differential.
export function GET(req) {
  const id = new URL(req.url).searchParams.get("id") || "1";
  const inner = /^\d+$/.test(id)
    ? `<h1>Lab item (fixed)</h1><p>1 fake item found: Widget (id ${id}).</p>`
    : `<h1>Lab item (fixed)</h1><p>0 fake items found.</p>`;
  return new Response(labPage("Lab item (fixed)", inner), { headers: LAB_HEADERS });
}
