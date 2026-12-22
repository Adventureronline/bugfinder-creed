export const dynamic = "force-dynamic";
// Lab DOM-XSS fixture bundle (Phase 3B). The vulnerable flow exists
// as TEXT for static analysis; the function is never invoked, so
// loading this script executes nothing. The fixed twin uses
// textContent. Served as JavaScript so Tier 1/Tier 2 bundle
// analysis sees it exactly like a real same-host script.
const BUNDLE = `
// BugFinder Creed lab DOM fixture (fake, never invoked)
function bfcLabDomVulnerable() {
  var q = location.hash.slice(1);
  document.getElementById("lab-out").innerHTML = q;
}
function bfcLabDomFixed() {
  var q = location.hash.slice(1);
  document.getElementById("lab-out").textContent = q;
}
`;
export function GET() {
  return new Response(BUNDLE, {
    headers: {
      "content-type": "text/javascript; charset=utf-8",
      "x-robots-tag": "noindex, nofollow",
      "cache-control": "no-store",
    },
  });
}
