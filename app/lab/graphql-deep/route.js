import { handleLabGraphqlDeep } from "../../../lib/lab-graphql-deep.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 5C): fake GraphQL endpoint with batching,
// field suggestions, no depth/alias limits, mutations over GET, APQ
// hash probing and sensitive fields readable unauthenticated. Fake
// data only; no real mutation exists.
export async function GET(req) { return handleLabGraphqlDeep(req, { safe: false }); }
export async function POST(req) { return handleLabGraphqlDeep(req, { safe: false }); }
