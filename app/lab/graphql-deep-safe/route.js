import { handleLabGraphqlDeep } from "../../../lib/lab-graphql-deep.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 5C): batching rejected, no field suggestions,
// depth/alias limits enforced, mutations over GET refused (405), no
// APQ, sensitive fields require the x-lab-user test header.
export async function GET(req) { return handleLabGraphqlDeep(req, { safe: true }); }
export async function POST(req) { return handleLabGraphqlDeep(req, { safe: true }); }
