import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
import { labComments, pushLabComment } from "../../../lib/lab-state.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 3B): stored XSS. A canary-shaped comment
// submitted via GET form (or POST) is stored in memory and rendered
// UNESCAPED on re-fetch. Only bfc-canary-shaped entries are stored
// (see lib/lab-state.js) so the public lab is not an XSS board.
function render() {
  const items = labComments.map((c) => `<li>${c}</li>`).join("");
  return labPage("Lab comment (vulnerable)",
    `<h1>Lab comments</h1><form method="get" action="/lab/comment">` +
    `<input name="comment" value=""><button>Post comment</button></form>` +
    `<ul>${items}</ul><p>Fake lab comments only.</p>`);
}
export function GET(req) {
  const comment = new URL(req.url).searchParams.get("comment");
  if (comment) pushLabComment(labComments, comment);
  return new Response(render(), { headers: LAB_HEADERS });
}
export async function POST(req) {
  const form = await req.formData().catch(() => null);
  const comment = form?.get("comment");
  if (comment) pushLabComment(labComments, String(comment));
  return new Response(render(), { headers: LAB_HEADERS });
}
