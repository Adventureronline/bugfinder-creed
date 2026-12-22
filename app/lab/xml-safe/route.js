import { handleLabXml } from "../../../lib/lab-injection.js";
export const dynamic = "force-dynamic";
// Phase 6A lab twin (xml-safe): see lib/lab-injection.js. Fake data only.
export async function GET(req) { return handleLabXml(req, { safe: true }); }
export async function POST(req) { return handleLabXml(req, { safe: true }); }
