import { labChainScenario } from "../../../lib/chain-discovery.js";
export const runtime = "nodejs";
// Labelled lab chain scenario (Phase 7C): synthetic lab-twin-shaped
// findings; shows discovery + executed-in-lab labelling. No target.
export async function GET() {
  return Response.json({ lab: true, ...labChainScenario() });
}
