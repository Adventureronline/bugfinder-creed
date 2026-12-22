import { buildOpenApiSpec } from "../../../../lib/developer-api.js";
export const runtime = "nodejs";
// OpenAPI 3.1 spec generated from the route constants in
// lib/developer-api.js, so it cannot drift from the real surface.
export async function GET(req) {
  const origin = new URL(req.url).origin;
  return Response.json(buildOpenApiSpec(origin), {
    headers: { "cache-control": "public, max-age=300" },
  });
}
