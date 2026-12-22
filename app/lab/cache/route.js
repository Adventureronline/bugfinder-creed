import { handleLabCache } from "../../../lib/lab-cache-ws.js";
export const dynamic = "force-dynamic";
// Phase 6B lab twin (cache): see lib/lab-cache-ws.js. Fake data only.
export async function GET(req) { return handleLabCache(req, { safe: false }); }
