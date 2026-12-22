import { labPage, LAB_HEADERS, escapeHtml } from "../../../lib/lab.js";
import { labCommentsSafe, pushLabComment } from "../../../lib/lab-state.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 3B): same stored-comment shape, rendered ESCAPED.
function render() {
  const items = labCommentsSafe.map((c) => `<li>${escapeHtml(c)}</li>`).join("");
  return labPage("Lab comment (fixed)",
    `<h1>Lab comments (fixed)</h1><form method="get" action="/lab/comment-safe">` +
    `<input name="comment" value=""><button>Post comment</button></form>` +
    `<ul>${items}</ul><p>Fake lab comments only.</p>`);
}
export function GET(req) {
  const comment = new URL(req.url).searchParams.get("comment");
  if (comment) pushLabComment(labCommentsSafe, comment);
  return new Response(render(), { headers: LAB_HEADERS });
}
export async function POST(req) {
  const form = await req.formData().catch(() => null);
  const comment = form?.get("comment");
  if (comment) pushLabComment(labCommentsSafe, String(comment));
  return new Response(render(), { headers: LAB_HEADERS });
}
