import { persistenceConfigured } from "../../../../lib/store.js";
import { apiKeysConfigured } from "../../../../lib/api-keys.js";
import { apiJson, requestId } from "../../../../lib/api-helpers.js";
import { API_VERSION, DOCS_PATH, OPENAPI_PATH } from "../../../../lib/developer-api.js";
export const runtime = "nodejs";
// Public health probe (no auth, no quota). Reports capability flags
// only — never configuration values.
export async function GET(req) {
  return apiJson({
    ok: true,
    service: "bugfinder-creed",
    apiVersion: API_VERSION,
    time: new Date().toISOString(),
    persistenceConfigured: persistenceConfigured(),
    apiKeysConfigured: apiKeysConfigured(),
    docs: DOCS_PATH,
    openapi: OPENAPI_PATH,
  }, { requestId: requestId(req) });
}
