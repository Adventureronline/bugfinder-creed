import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin: fake SQL behaviour — a quote yields a SQL error text,
// AND 1=1 keeps the row, AND 1=2 removes it. No database exists here.
export function GET(req) {
  const id = new URL(req.url).searchParams.get("id") || "1";
  let inner;
  if (id.includes("'") && !/AND/i.test(id)) {
    inner = `<h1>Lab item</h1><p>Database error: You have an error in your SQL syntax (fake lab error, no database).</p>`;
  } else if (/AND\s+1\s*=\s*2/i.test(id)) {
    inner = `<h1>Lab item</h1><p>0 fake items found.</p>`;
  } else {
    inner = `<h1>Lab item</h1><p>1 fake item found: Widget (id ${id.replace(/[^0-9]/g, "") || "1"}).</p>`;
  }
  return new Response(labPage("Lab item (vulnerable)", inner), { headers: LAB_HEADERS });
}
