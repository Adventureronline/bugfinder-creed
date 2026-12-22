import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 4A): same location.hash source, textContent sink.
// A canary payload renders as inert text — no marker element, no
// handler execution. DOM-exec verdict must be inconclusive here.
export function GET() {
  return new Response(labPage("Lab DOM exec (fixed)",
    `<h1>Lab DOM exec (fixed)</h1><div id="lab-out">waiting for fragment…</div>` +
    `<script>
      var q = decodeURIComponent(location.hash.slice(1));
      document.getElementById("lab-out").textContent = q || "no fragment";
    </script>`),
    { headers: LAB_HEADERS });
}
