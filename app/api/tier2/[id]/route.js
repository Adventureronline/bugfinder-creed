import { getTier2Scan, isValidScanId } from "../../../../lib/store.js";
export const runtime = "nodejs";
// Private-by-link, same as Tier 1 reports: no listing endpoint.
export async function GET(_req, { params }) {
  const { id } = await params;
  if (!isValidScanId(id)) return Response.json({ error: "Invalid Tier 2 report id." }, { status: 400 });
  const report = await getTier2Scan(id);
  if (!report) return Response.json({ error: "Tier 2 report not found." }, { status: 404 });
  return Response.json(report);
}
