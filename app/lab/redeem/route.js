import { handleLabRedeem } from "../../../lib/lab-redeem.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 5B): single-use coupon LABRACE consumed
// check-then-act with a delay — parallel requests can all succeed.
// Fake data only; in-memory per-instance state (see lib/lab-redeem.js
// for the serverless caveat).
export async function GET(req) { return handleLabRedeem(req, { safe: false }); }
export async function POST(req) { return handleLabRedeem(req, { safe: false }); }
