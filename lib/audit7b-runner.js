// Phase 7B runner flag/config plumbing (separate module: runner
// file is at deploy-size limit). Flags designate endpoints per
// family; --audit7b-file loads the full grouped JSON config.
// Reset token sample comes from env BFC_RESET_TOKEN_SAMPLE only —
// never a flag value, never shown in plan/audit/outputs.
import { readFileSync } from "node:fs";
import { validateAudit7bConfig } from "./audit7b.js";

const VALUE_FLAGS = {
  "--audit7b-file": "audit7bFile",
  "--audit7b-traversal-url": "audit7bTraversalUrl",
  "--audit7b-traversal-param": "audit7bTraversalParam",
  "--audit7b-injection-url": "audit7bInjectionUrl",
  "--audit7b-injection-field": "audit7bInjectionField",
  "--audit7b-host-url": "audit7bHostUrl",
  "--audit7b-host-reset-url": "audit7bHostResetUrl",
  "--audit7b-cache-deception-url": "audit7bCacheDeceptionUrl",
  "--audit7b-oauth-url": "audit7bOauthUrl",
  "--audit7b-discovery-url": "audit7bDiscoveryUrl",
  "--audit7b-reset-check-url": "audit7bResetCheckUrl",
  "--audit7b-mass-url": "audit7bMassUrl",
  "--audit7b-unauth-url": "audit7bUnauthUrl",
  "--audit7b-proto-url": "audit7bProtoUrl",
  "--audit7b-hpp-url": "audit7bHppUrl",
  "--audit7b-hpp-param": "audit7bHppParam",
  "--audit7b-rate-url": "audit7bRateUrl",
};

export function applyAudit7bFlag(args, flag, next) {
  if (flag === "--audit7b") { args.audit7b = true; return true; }
  const key = VALUE_FLAGS[flag];
  if (!key) return false;
  args.audit7b = true;
  args[key] = next();
  return true;
}

export const AUDIT7B_USAGE = `  --audit7b [--audit7b-file <json>]
                            Phase 7B audit families (opt-in, designated
                            endpoints, <=40 requests total, canary-safe):
                            traversal (public-file shape only), NoSQL/
                            command/LDAP/XPath differentials, host-header,
                            cache deception, OAuth redirect_uri/state/PKCE,
                            reset token (sample via env
                            BFC_RESET_TOKEN_SAMPLE, never stored), mass
                            assignment/BFLA, prototype pollution, HPP,
                            deserialization format, SRI/clickjacking
                            (passive), sensitive-endpoint rate limit
                            (<=10 invalid, stops on lockout). Endpoint
                            flags: --audit7b-traversal-url/-param,
                            -injection-url/-field, -host-url,
                            -host-reset-url, -cache-deception-url,
                            -oauth-url, -discovery-url,
                            -reset-check-url, -mass-url, -unauth-url,
                            -proto-url, -hpp-url/-param, -rate-url.
                            Lab: --audit7b-file with /lab/audit7b/* URLs
                            (safe twins /lab/audit7b-safe/*).`;

export function audit7bRequested(opts) {
  return Boolean(opts.audit7b || opts.audit7bData !== undefined);
}

// buildAudit7bRunnerConfig(opts, {program, decideProgramScope, env})
// -> { def, summary, refusals } — summary carries family names,
// paths and planned count only (no values).
export function buildAudit7bRunnerConfig(opts, { program,
  decideProgramScope, env = process.env } = {}) {
  const refusals = [];
  let raw = opts.audit7bData;
  if (raw === undefined && opts.audit7bFile) {
    try { raw = JSON.parse(readFileSync(opts.audit7bFile, "utf8")); }
    catch { refusals.push("Audit 7B config file is not readable JSON."); }
  }
  if (raw === undefined) {
    raw = {};
    const put = (family, obj) => {
      const anchor = obj.url ?? obj.authorizeUrl ?? obj.checkUrl ??
        obj.tokenSample;
      if (anchor !== undefined) raw[family] = obj;
    };
    put("traversal", { url: opts.audit7bTraversalUrl,
      param: opts.audit7bTraversalParam || "file" });
    put("injection", { url: opts.audit7bInjectionUrl,
      field: opts.audit7bInjectionField });
    put("hostHeader", { url: opts.audit7bHostUrl,
      resetUrl: opts.audit7bHostResetUrl });
    put("cacheDeception", { url: opts.audit7bCacheDeceptionUrl });
    put("oauth", { authorizeUrl: opts.audit7bOauthUrl,
      discoveryUrl: opts.audit7bDiscoveryUrl });
    put("reset", { checkUrl: opts.audit7bResetCheckUrl,
      tokenSample: env.BFC_RESET_TOKEN_SAMPLE || undefined });
    put("massAssignment", { url: opts.audit7bMassUrl,
      unauthUrl: opts.audit7bUnauthUrl });
    put("prototype", { url: opts.audit7bProtoUrl });
    put("hpp", { url: opts.audit7bHppUrl,
      param: opts.audit7bHppParam || "q" });
    put("sensitiveRateLimit", { url: opts.audit7bRateUrl });
  } else if (env.BFC_RESET_TOKEN_SAMPLE && raw.reset &&
      !raw.reset.tokenSample) {
    raw = { ...raw, reset: { ...raw.reset,
      tokenSample: env.BFC_RESET_TOKEN_SAMPLE } };
  }
  if (refusals.length) return { def: undefined, summary: null, refusals };
  const validated = validateAudit7bConfig(raw,
    { baseUrl: opts.target || undefined });
  if (!validated.ok) {
    refusals.push(...validated.errors.map((e) => `Audit 7B config invalid: ${e}`));
    return { def: undefined, summary: null, refusals };
  }
  if (program && decideProgramScope) {
    for (const url of validated.config.designatedUrls) {
      const d = decideProgramScope(url, program);
      if (!d.allowed &&
          !(d.reasons.length === 1 && /denylisted/.test(d.reasons[0])))
        refusals.push(`Audit 7B endpoint (${new URL(url).pathname}) is outside program scope: ${d.reasons.join(" ")}`);
    }
  }
  return {
    def: raw,
    summary: { families: validated.config.families,
      plannedRequests: validated.config.plannedRequests,
      paths: validated.config.designatedUrls.map((u) => new URL(u).pathname),
      valuesStored: false },
    refusals,
  };
}
