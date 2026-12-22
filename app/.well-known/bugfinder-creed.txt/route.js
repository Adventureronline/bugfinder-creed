export const runtime = "nodejs";
export const dynamic = "force-dynamic";
// Self-verification: when BFC_SELF_VERIFY_TOKEN is set in the deployment
// environment, this host serves its own ownership token so the verify
// flow can be proven end-to-end on bugfinder-creed.vercel.app itself.
export async function GET() {
  const token = process.env.BFC_SELF_VERIFY_TOKEN;
  if (!token) return new Response("Not found", { status: 404 });
  return new Response(`bfc-verify=${token}\n`, {
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
  });
}
