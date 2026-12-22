export const dynamic = "force-dynamic";
// FIXED twin: env file not exposed.
export function GET() {
  return new Response("Not found.", { status: 404, headers: { "content-type": "text/plain", "x-robots-tag": "noindex, nofollow" } });
}
