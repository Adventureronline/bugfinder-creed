import { handleLabCheckout } from "../../../../lib/lab-checkout.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 5A): multi-step checkout with NO server-side
// state machine — confirm succeeds in a fresh session (step-skip /
// order inversion), coupon LAB10 replays for repeated discounts, and a
// tampered client price is accepted. Fake data only; in-memory state
// keyed by the lab_checkout session cookie.
export async function GET(req, { params }) {
  const { step } = await params;
  return handleLabCheckout(req, step, { safe: false });
}
export async function POST(req, { params }) {
  const { step } = await params;
  return handleLabCheckout(req, step, { safe: false });
}
