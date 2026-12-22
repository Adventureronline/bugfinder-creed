export const dynamic = "force-dynamic";
// VULNERABLE fixture: fake exposed env file. Every value is fake and
// labelled; there are no real secrets here.
export function GET() {
  return new Response(
    "# BugFinder Creed lab fixture — fake data only\nBFC_LAB_FAKE=1\nFAKE_DATABASE_URL=postgres://fake:fake@example.invalid/fake\nFAKE_API_KEY=lab-fake-not-a-real-key\n",
    { headers: { "content-type": "text/plain; charset=utf-8", "x-robots-tag": "noindex, nofollow", "cache-control": "no-store" } });
}
