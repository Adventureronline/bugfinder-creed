import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 3B): allowlist-only server fetch. Only
// example.com is fetchable; canary/attacker URLs are refused, so
// the blind-SSRF canary must stay silent.
export async function GET(req) {
  const target = new URL(req.url).searchParams.get("url") || "";
  let parsed;
  try { parsed = new URL(target); } catch {
    return new Response(labPage("Lab fetch (fixed)", `<h1>Bad URL</h1>`),
      { status: 400, headers: LAB_HEADERS });
  }
  if (parsed.hostname !== "example.com" || parsed.protocol !== "https:")
    return new Response(labPage("Lab fetch (fixed)",
      `<h1>Refused</h1><p>Only https://example.com is allowlisted.</p>`),
      { status: 403, headers: LAB_HEADERS });
  return new Response(labPage("Lab fetch (fixed)",
    `<h1>Allowlisted</h1><p>Would fetch the allowlisted host (not actually fetched in the fixture).</p>`),
    { headers: LAB_HEADERS });
}
