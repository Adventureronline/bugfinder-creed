import { handleLabWs } from "../../../lib/lab-cache-ws.js";
export const dynamic = "force-dynamic";
// Phase 6B lab twin (ws-safe mock): see lib/lab-cache-ws.js. Fake data only.
export async function GET(req) { return handleLabWs(req, { safe: true }); }
