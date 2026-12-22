import { getScan, isValidScanId } from "../../../../lib/store.js";
export const runtime = "nodejs";
// Private-by-link: fetch one report by its unguessable id.
// Deliberately no listing endpoint — there is no public scan gallery.
export async function GET(_req, { params }) {
  const { id } = await params;
  if (!isValidScanId(id)) return Response.json({ error: "Invalid scan id." }, { status: 400 });
  const report = await getScan(id);
  if (!report) return Response.json({ error: "Scan not found." }, { status: 404 });
  return Response.json(report);
}
