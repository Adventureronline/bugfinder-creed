import { handleLabRender } from "../../../lib/lab-injection.js";
export const dynamic = "force-dynamic";
// Phase 6A lab twin (render-safe): see lib/lab-injection.js. Fake data only.
export async function GET(req) { return handleLabRender(req, { safe: true }); }
export async function POST(req) { return handleLabRender(req, { safe: true }); }
