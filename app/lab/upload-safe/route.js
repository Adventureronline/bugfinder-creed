import { handleLabUpload } from "../../../lib/lab-injection.js";
export const dynamic = "force-dynamic";
// Phase 6A lab twin (upload-safe): see lib/lab-injection.js. Fake data only.
export async function GET(req) { return handleLabUpload(req, { safe: true }); }
export async function POST(req) { return handleLabUpload(req, { safe: true }); }
