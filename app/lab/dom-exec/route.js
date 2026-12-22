import { labPage, LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 4A): real DOM XSS flow — location.hash is
// decoded and assigned to innerHTML, so a canary payload in the
// fragment executes its inline handler in a real browser. Guard: only
// bfc-canary-shaped fragments take the vulnerable path; anything else
// renders as text, so the public lab is not a general XSS board.
// Static analysis candidate-flags the flow below; execution proof is
// runner-side only (--dom-exec with your own Chrome).
export function GET() {
  return new Response(labPage("Lab DOM exec (vulnerable)",
    `<h1>Lab DOM exec</h1><div id="lab-out">waiting for fragment…</div>` +
    `<script>
      var q = decodeURIComponent(location.hash.slice(1));
      if (q.indexOf("bfc-canary") !== -1) {
        document.getElementById("lab-out").innerHTML = q;
      } else {
        document.getElementById("lab-out").textContent = q || "no fragment";
      }
    </script>`),
    { headers: LAB_HEADERS });
}
