import { handleLabAudit7b } from "../../../../lib/lab-audit7b.js";
export const dynamic = "force-dynamic";
// SAFE twins (Phase 7B): traversal marker, NoSQL/command/LDAP/
// XPath shapes, host-header reflection, cache deception, OAuth open
// redirect_uri, reset reuse, mass assignment, prototype pollution,
// HPP, unthrottled sensitive login, frameable page, SRI-less script.
// Fake data only; see lib/lab-audit7b.js.
export async function GET(req, { params }) {
  const { case: parts } = await params;
  return handleLabAudit7b(req, (parts || []).join("/"), { safe: true });
}
export async function POST(req, { params }) {
  const { case: parts } = await params;
  return handleLabAudit7b(req, (parts || []).join("/"), { safe: true });
}
export async function PUT(req, { params }) {
  const { case: parts } = await params;
  return handleLabAudit7b(req, (parts || []).join("/"), { safe: true });
}
export async function PATCH(req, { params }) {
  const { case: parts } = await params;
  return handleLabAudit7b(req, (parts || []).join("/"), { safe: true });
}
