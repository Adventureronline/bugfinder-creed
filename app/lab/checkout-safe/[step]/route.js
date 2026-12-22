import { handleLabCheckout } from "../../../../lib/lab-checkout.js";
export const dynamic = "force-dynamic";
// SAFE twin (Phase 5A): strict server-side checkout state machine —
// out-of-order steps and fresh-session confirm are rejected (409),
// coupon LAB10 is consumed exactly once, and pay must match the
// server-side total. Fake data only; in-memory state keyed by the
// lab_checkout_safe session cookie.
export async function GET(req, { params }) {
  const { step } = await params;
  return handleLabCheckout(req, step, { safe: true });
}
export async function POST(req, { params }) {
  const { step } = await params;
  return handleLabCheckout(req, step, { safe: true });
}
