// Phase 5A lab checkout fixtures: multi-step workflow twins.
// cart -> details (coupon) -> pay (price) -> confirm, fake data only.
// Vulnerable twin: NO server-side state machine — confirm succeeds in a
// fresh session (step-skip / order inversion), the coupon can be
// replayed for repeated discounts, and a tampered client price is
// accepted. Safe twin: strict state machine — out-of-order, replayed
// coupon and tampered price are all rejected (409/400).
// State is in-memory keyed by the session cookie (per-instance and
// ephemeral by design, like lib/lab-state.js): the fixtures prove
// workflow-check behaviour, not durable storage.
import { randomBytes } from "node:crypto";
import { LAB_HEADERS, labPage } from "./lab.js";
import { cookieValue } from "./lab-auth.js";

export const LAB_CHECKOUT_STEPS = ["cart", "details", "pay", "confirm"];
export const LAB_CHECKOUT_PRICE = 100;
export const LAB_CHECKOUT_COUPON = "LAB10";
export const LAB_CHECKOUT_DISCOUNT = 10;

const vulnSessions = new Map();
const safeSessions = new Map();

function sessionsFor(safe) { return safe ? safeSessions : vulnSessions; }
function cookieName(safe) { return safe ? "lab_checkout_safe" : "lab_checkout"; }

function newSession() {
  return {
    orderId: `lab-order-${randomBytes(6).toString("hex")}`,
    stage: "new", // new -> cart -> details -> pay -> confirm
    total: LAB_CHECKOUT_PRICE,
    couponUses: 0,
    paid: false,
    confirmed: false,
  };
}

function sessionFor(req, safe, { create = false } = {}) {
  const map = sessionsFor(safe);
  let id = cookieValue(req, cookieName(safe));
  let state = id ? map.get(id) : null;
  let setCookie = null;
  if (!state && create) {
    id = randomBytes(12).toString("hex");
    state = newSession();
    map.set(id, state);
    while (map.size > 100) map.delete(map.keys().next().value); // FIFO cap
    setCookie = `${cookieName(safe)}=${id}; Path=/lab; Secure; HttpOnly; SameSite=Lax`;
  }
  return { id, state, setCookie };
}

function json(body, status, setCookie) {
  const headers = { ...LAB_HEADERS, "content-type": "application/json" };
  if (setCookie) headers["set-cookie"] = setCookie;
  return new Response(JSON.stringify(body), { status, headers });
}

async function fields(req) {
  const text = await req.text();
  if ((req.headers.get("content-type") || "").includes("application/json")) {
    try { return JSON.parse(text || "{}"); } catch { return {}; }
  }
  return Object.fromEntries(new URLSearchParams(text));
}

// handleLabCheckout(req, step, { safe }) — shared by the two route
// trees. POST performs the step; GET describes the fixture.
export async function handleLabCheckout(req, step, { safe = false } = {}) {
  const base = safe ? "/lab/checkout-safe" : "/lab/checkout";
  if (!LAB_CHECKOUT_STEPS.includes(step))
    return json({ ok: false, error: "unknown checkout step (lab fixture)" }, 404);
  if (req.method === "GET") {
    return new Response(labPage(`Lab checkout ${step}${safe ? " (safe)" : ""}`,
      `<h1>Lab checkout: ${step}${safe ? " (safe twin)" : " (vulnerable twin)"}</h1>` +
      `<p>Multi-step workflow fixture: POST ${base}/cart → ${base}/details ` +
      `(coupon ${LAB_CHECKOUT_COUPON}) → ${base}/pay (price) → ${base}/confirm. ` +
      (safe
        ? "Server-side state machine: out-of-order steps, coupon replay and tampered prices are rejected."
        : "No state machine: confirm works fresh, coupon replays, tampered price is accepted.") +
      ` Fake data only. See programs/workflow-lab.json for the workflow definition.</p>`),
      { headers: LAB_HEADERS });
  }
  if (req.method !== "POST")
    return json({ ok: false, error: "method not allowed (lab fixture)" }, 405);
  const params = await fields(req);
  // Vulnerable twin creates a session on any step (that is the bug);
  // safe twin only creates at cart and demands state thereafter.
  const { state, setCookie } = sessionFor(req, safe, { create: !safe || step === "cart" });
  const reject = (status, error) => json({ ok: false, step, error }, status, setCookie);
  if (!state)
    return reject(409, "checkout state machine: no checkout session; start at cart (lab fixture)");
  const ok = (extra = {}) => json({
    ok: true, step, orderId: state.orderId, total: state.total,
    stage: state.stage, ...extra,
  }, 200, setCookie);

  if (step === "cart") {
    if (safe && params.qty !== undefined &&
        (!Number.isInteger(Number(params.qty)) || Number(params.qty) < 1))
      return reject(400, "quantity must be a positive integer (lab fixture)");
    state.stage = "cart";
    state.total = LAB_CHECKOUT_PRICE;
    state.couponUses = 0;
    state.paid = false;
    state.confirmed = false;
    return ok({ item: "lab-widget" });
  }
  if (step === "details") {
    if (safe && state.stage !== "cart")
      return reject(409, "checkout state machine: details requires cart first (lab fixture)");
    if (String(params.coupon || "") === LAB_CHECKOUT_COUPON) {
      if (safe && state.couponUses >= 1)
        return reject(409, "coupon already consumed (lab fixture)");
      state.couponUses++;
      state.total = Math.max(0, state.total - LAB_CHECKOUT_DISCOUNT);
    }
    if (safe || state.stage === "cart") state.stage = "details";
    return ok({ couponUses: state.couponUses });
  }
  if (step === "pay") {
    if (safe && state.stage !== "details")
      return reject(409, "checkout state machine: pay requires details first (lab fixture)");
    const price = Number(params.price);
    if (safe && price !== state.total)
      return reject(400, "price does not match server-side total (lab fixture)");
    if (!safe && Number.isFinite(price)) state.total = price; // tamper accepted
    state.paid = true;
    state.stage = "pay";
    return ok({ paid: true });
  }
  // confirm
  if (safe) {
    if (!state || state.stage !== "pay" || !state.paid)
      return reject(409, "checkout state machine: confirm requires payment first (lab fixture)");
    if (params.orderId && String(params.orderId) !== state.orderId)
      return reject(400, "orderId mismatch (lab fixture)");
  }
  state.confirmed = true;
  state.stage = "confirm";
  return ok({ confirmed: true });
}
