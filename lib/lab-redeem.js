// Phase 5B lab race fixtures: coupon-redeem twins.
//
// Coupon LABRACE is single-use. State is keyed by (twin, runId,
// coupon) so each tester run uses a fresh runId test value and does
// not consume the fixture for the next person; reusing a runId
// replays against the already-consumed bucket (all rejections).
//
// Vulnerable twin: check-then-act with an artificial delay between
// the check and the consume — parallel requests all pass the check
// before any of them records the redemption, so the single-use
// coupon succeeds many times (classic CWE-362 shape).
// Safe twin: check-and-consume happens synchronously (atomic in
// Node's single thread) BEFORE any await, so exactly one parallel
// request succeeds and the rest are rejected.
//
// State is in-memory and per-instance/ephemeral (like lib/lab-state.js
// and lib/lab-checkout.js). Caveat: on serverless hosting, parallel
// requests may land on DIFFERENT instances with separate memory —
// the safe twin can then appear to succeed more than once and the
// vulnerable twin's count varies. The hosted twins are a
// demonstration; the mock/local behaviour is the proof. Fake data
// only; nothing of value is granted.
import { LAB_HEADERS, labPage } from "./lab.js";

export const LAB_RACE_COUPON = "LABRACE";
const buckets = new Map(); // key -> { successes, createdAt }
const MAX_BUCKETS = 200;
const BUCKET_TTL_MS = 3600_000;
const VULN_DELAY_MS = 60;

function bucketFor(key) {
  const now = Date.now();
  for (const [k, v] of buckets)
    if (now - v.createdAt > BUCKET_TTL_MS) buckets.delete(k);
  let bucket = buckets.get(key);
  if (!bucket) {
    bucket = { successes: 0, createdAt: now };
    buckets.set(key, bucket);
    while (buckets.size > MAX_BUCKETS) buckets.delete(buckets.keys().next().value);
  }
  return bucket;
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status, headers: { ...LAB_HEADERS, "content-type": "application/json" },
  });
}

async function fields(req) {
  const url = new URL(req.url);
  const out = Object.fromEntries(url.searchParams);
  if (req.method === "POST") {
    const text = await req.text().catch(() => "");
    if ((req.headers.get("content-type") || "").includes("application/json")) {
      try { Object.assign(out, JSON.parse(text || "{}")); } catch { /* ignore */ }
    } else {
      for (const [k, v] of new URLSearchParams(text)) out[k] = v;
    }
  }
  return out;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// handleLabRedeem(req, { safe }) — GET or POST, params:
// coupon=LABRACE (required), runId=<fresh test value per run>.
export async function handleLabRedeem(req, { safe = false } = {}) {
  const twin = safe ? "redeem-safe" : "redeem";
  if (req.method === "GET" && !new URL(req.url).searchParams.has("coupon")) {
    return new Response(labPage(`Lab ${twin}`,
      `<h1>Lab coupon redeem${safe ? " (safe twin)" : " (vulnerable twin)"}</h1>` +
      `<p>Single-use coupon <span class="mono">${LAB_RACE_COUPON}</span>. ` +
      `POST (or GET) with <span class="mono">coupon=${LAB_RACE_COUPON}</span> and a ` +
      `<span class="mono">runId</span> test value you have not used before. ` +
      (safe
        ? "This twin consumes atomically: exactly one parallel request succeeds."
        : "This twin checks, waits, then consumes: parallel requests can all succeed.") +
      `</p><p>Fake data only. In-memory, per-instance state: on serverless ` +
      `hosting parallel requests may hit different instances, so counts ` +
      `there are a demonstration, not a proof.</p>`),
      { headers: { ...LAB_HEADERS, "content-type": "text/html" } });
  }
  if (!["GET", "POST"].includes(req.method))
    return json({ ok: false, error: "method not allowed (lab fixture)" }, 405);
  const f = await fields(req);
  const coupon = String(f.coupon || "");
  const runId = String(f.runId || "default").slice(0, 64);
  if (coupon !== LAB_RACE_COUPON)
    return json({ ok: false, redeemed: false, error: "unknown coupon (lab fixture)" }, 400);
  const bucket = bucketFor(`${safe ? "safe" : "vuln"}|${runId}|${coupon}`);

  if (safe) {
    // Atomic check-and-consume: no await between check and increment,
    // so parallel requests cannot interleave here.
    if (bucket.successes >= 1)
      return json({ ok: false, redeemed: false, error: "coupon already redeemed (lab fixture)", successes: bucket.successes }, 409);
    bucket.successes++;
    await sleep(VULN_DELAY_MS); // same latency as vuln twin, after consuming
    return json({ ok: true, redeemed: true, successes: bucket.successes, twin });
  }

  // Vulnerable check-then-act: the delay sits BETWEEN check and act.
  if (bucket.successes >= 1)
    return json({ ok: false, redeemed: false, error: "coupon already redeemed (lab fixture)", successes: bucket.successes }, 409);
  await sleep(VULN_DELAY_MS);
  bucket.successes++;
  return json({ ok: true, redeemed: true, successes: bucket.successes, twin });
}
