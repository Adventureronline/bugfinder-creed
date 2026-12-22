import { handleLabRedeem } from "../../../lib/lab-redeem.js";
export const dynamic = "force-dynamic";
// SAFE twin (Phase 5B): coupon LABRACE consumed atomically — exactly
// one parallel request succeeds, the rest are rejected. Fake data
// only; in-memory per-instance state (serverless caveat in
// lib/lab-redeem.js).
export async function GET(req) { return handleLabRedeem(req, { safe: true }); }
export async function POST(req) { return handleLabRedeem(req, { safe: true }); }
