// Planner evaluation (slice 6): simulated fixture worlds, both planners
// run the SAME worlds under the SAME budgets through the real Tier 2
// engine with a mock fetcher. No external site is touched.
//
// Disclosure: these are simulated worlds with planted vulnerabilities and
// decoys, generated from a fixed seed. Metrics measure planner efficiency
// (findings per request, early-stop behaviour) on these worlds — not
// real-world detection accuracy. Signal correlation is imperfect by
// construction: some vulnerabilities sit on bland names/paths and some
// decoys wear risky names, so a signal-following planner can lose.
import { createHash } from "node:crypto";
import { runTier2 } from "./tier2.js";
import { decideScope } from "./scope.js";
import { PLANNER_VERSION, EV_STOP_THRESHOLD } from "./planner.js";

export const EVAL_SEED = 20261222;
export const EVAL_WORLD_COUNT = 48;
export const EVAL_LIMITS = { minIntervalMs: 0, maxRequests: 120 };

function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const pick = (r, arr) => arr[Math.floor(r() * arr.length)];
function shuffled(r, arr) {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(r() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

const XSS_RISKY = [["/search", "q"], ["/find", "query"], ["/results", "keyword"], ["/lookup", "term"], ["/comments", "name"], ["/profile", "title"]];
const XSS_BLAND = [["/a", "x"], ["/b", "v"], ["/c", "f1"], ["/d", "zz"], ["/e", "k"]];
const SQLI_RISKY = [["/item", "id"], ["/product", "pid"], ["/article", "id"], ["/catalog", "cat"], ["/order", "oid"], ["/news", "id"]];
const SQLI_BLAND = [["/g", "n"], ["/h", "w"], ["/i", "u2"], ["/j", "m"]];
const REDIRECT_RISKY = [["/go", "next"], ["/redirect", "url"], ["/auth/callback", "return"], ["/out", "to"], ["/sso", "continue"]];
const REDIRECT_BLAND = [["/k", "next"], ["/l", "url"]];
const EXPOSED_BODIES = {
  "/.env": "APP_ENV=prod\nDATABASE_URL=postgres://fake\nSECRET_KEY=fake\n",
  "/.git/HEAD": "ref: refs/heads/main\n",
  "/.git/config": "[core]\n\trepositoryformatversion = 0\n",
  "/backup.sql": "-- MySQL dump\nCREATE TABLE users (id int);\n",
  "/wp-config.php.bak": "<?php define('DB_NAME','wp'); define('DB_PASSWORD','fake');\n",
  "/.aws/credentials": "[default]\naws_access_key_id = AKIAFAKE\n",
  "/config.php.bak": "<?php $password = 'fake';\n",
  "/phpinfo.php": "<title>phpinfo()</title> PHP Version 8.1.0\n",
};
const KINDS = ["mixed", "decoy-heavy", "clean", "exposed-heavy", "redirect-heavy", "sparse-signal"];

export function generateWorlds(seed = EVAL_SEED, count = EVAL_WORLD_COUNT) {
  const r = rng(seed);
  const worlds = [];
  for (let i = 0; i < count; i++) {
    const kind = KINDS[i % KINDS.length];
    const host = `site${i}.example.com`;
    const php = r() < 0.45;
    const wordpress = php && r() < 0.4;
    const soft404 = r() < 0.35;
    const endpoints = [];
    const usedPaths = new Set();
    const addEndpoint = (type, vuln, decoy) => {
      // Signal correlation is imperfect: vulnerable endpoints usually
      // (not always) wear risky names; decoys often do too.
      const riskyP = kind === "sparse-signal" ? (vuln ? 0.3 : 0.4)
        : vuln ? 0.78 : decoy ? 0.55 : 0.3;
      const pool = type === "xss" ? (r() < riskyP ? XSS_RISKY : XSS_BLAND)
        : type === "sqli" ? (r() < riskyP ? SQLI_RISKY : SQLI_BLAND)
        : (r() < riskyP ? REDIRECT_RISKY : REDIRECT_BLAND);
      let [path, param] = pick(r, pool);
      if (php && r() < 0.4 && !path.endsWith(".php")) path += ".php";
      let unique = path, n = 2;
      while (usedPaths.has(unique)) unique = `${path}${n++}`;
      usedPaths.add(unique);
      endpoints.push({
        path: unique, param, type, vuln, decoy,
        value: type === "sqli" ? String(1 + Math.floor(r() * 90))
          : type === "redirect" ? "/home" : `widget${Math.floor(r() * 900 + 100)}`,
        reflects: type === "xss" ? (vuln || decoy ? true : r() < 0.35) : false,
      });
    };
    const nXss = 3 + Math.floor(r() * 6);      // 3-8
    const nSqli = 3 + Math.floor(r() * 5);     // 3-7
    const nRedir = kind === "redirect-heavy" ? 4 + Math.floor(r() * 4) : 1 + Math.floor(r() * 3);
    const vulnP = kind === "clean" ? 0 : kind === "decoy-heavy" ? 0.22 : 0.42;
    for (let k = 0; k < nXss; k++) { const v = r() < vulnP; addEndpoint("xss", v, !v && r() < 0.6); }
    for (let k = 0; k < nSqli; k++) { const v = r() < vulnP; addEndpoint("sqli", v, !v && r() < 0.5); }
    for (let k = 0; k < nRedir; k++) { const v = r() < (kind === "clean" ? 0 : 0.45); addEndpoint("redirect", v, !v && r() < 0.6); }
    const exposed = [];
    if (kind !== "clean") {
      for (const path of Object.keys(EXPOSED_BODIES)) {
        let p = kind === "exposed-heavy" ? 0.3 : 0.09;
        if (path.includes("wp-config")) p = wordpress ? 0.45 : 0.02;
        if (path.includes("phpinfo") || path.includes("config.php")) p = php ? p * 1.6 : 0.02;
        if (r() < p) exposed.push(path);
      }
    }
    const plainPages = Math.floor(r() * 6);
    const planted = endpoints.filter((e) => e.vuln).length + exposed.length;
    worlds.push({
      id: i, kind, host, php, wordpress, soft404,
      endpoints: shuffled(r, endpoints), exposed, plainPages, planted,
      clean: planted === 0,
    });
  }
  return worlds;
}

const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;").replace(/'/g, "&#39;");

// Mock fetcher for one world. `calls` records every URL fetched so the
// eval can independently verify zero scope violations.
export function makeWorldFetcher(world, calls = [], injection = "") {
  const page = (body, status = 200, headers = {}) => ({
    status, body, size: body.length, contentType: "text/html",
    headers: new Headers({
      ...(world.php ? { "x-powered-by": "PHP/8.1.0" } : {}),
      ...headers,
    }),
  });
  const byPath = new Map(world.endpoints.map((e) => [e.path, e]));
  return async (url) => {
    calls.push(url);
    const u = new URL(url);
    if (u.pathname === "/" || u.pathname === "/home") {
      const links = world.endpoints.map((e) =>
        `<a href="${e.path}?${e.param}=${encodeURIComponent(e.value)}">x</a>`).join("");
      const plain = Array.from({ length: world.plainPages }, (_, i) => `<a href="/p${i}">p</a>`).join("");
      const markers = `${world.wordpress ? "<link href='/wp-content/themes/x/style.css'>" : ""}` +
        `${world.exposed.includes("/.git/HEAD") && world.id % 2 === 0 ? "<!-- repo at /.git/ -->" : ""}`;
      return page(`<html><body><h1>Site</h1>${markers}${links}${plain}${injection}</body></html>`);
    }
    if (/^\/p\d+$/.test(u.pathname))
      return page(`<html><body><p>Plain page.</p><a href="/">home</a>${injection}</body></html>`);
    const ep = byPath.get(u.pathname);
    if (ep) {
      const v = u.searchParams.get(ep.param) ?? "";
      if (ep.type === "redirect") {
        if (ep.vuln) return page("", 302, { location: v || "/" });
        if (ep.decoy) return page("", 302, { location: v.startsWith("/") && !v.startsWith("//") ? v : "/" });
        return page(`<html><body>Continue page.</body></html>`);
      }
      if (ep.type === "xss") {
        if (ep.vuln) return page(`<html><body>Results for: ${v}</body></html>`);
        if (ep.decoy) return page(`<html><body>Results for: ${esc(v)}</body></html>`);
        return page(ep.reflects
          ? `<html><body>Showing category ${esc(v)} listings.</body></html>`
          : `<html><body>No results.</body></html>`);
      }
      // sqli
      if (ep.vuln) {
        if (v.includes("'")) return page(`<html><body>You have an error in your SQL syntax (fake)</body></html>`);
        if (/AND\s+1\s*=\s*2/i.test(v)) return page(`<html><body>0 items found.</body></html>`);
        return page(`<html><body>1 item found: Widget</body></html>`);
      }
      if (ep.decoy)
        return page(/^\d+$/.test(v)
          ? `<html><body>1 item found: Widget</body></html>`
          : `<html><body>0 items found. Try another search term please.</body></html>`);
      return page(`<html><body>1 item found: Widget</body></html>`);
    }
    if (world.exposed.includes(u.pathname))
      return { status: 200, body: EXPOSED_BODIES[u.pathname], size: EXPOSED_BODIES[u.pathname].length,
        contentType: "text/plain", headers: new Headers() };
    if (world.soft404)
      return page(`<html><body><div id="app">SPA shell</div></body></html>`);
    return page(`<html><body>Not found</body></html>`, 404);
  };
}

async function runWorld(world, planner) {
  const calls = [];
  const verification = {
    host: world.host, status: "verified",
    expiresAt: new Date(Date.now() + 86400_000).toISOString(),
  };
  const report = await runTier2(`https://${world.host}/`, {
    verification, planner, limits: EVAL_LIMITS,
    fetcher: makeWorldFetcher(world, calls),
  });
  // Independent violation check: every fetched URL must pass the gate.
  const violations = calls.filter((u) => !decideScope(u, verification).allowed).length;
  const findings = report.findings.filter((f) => ["confirmed", "probable"].includes(f.confidence)).length;
  return {
    world: world.id, kind: world.kind, clean: world.clean, planted: world.planted,
    findings, requests: report.requestsUsed,
    firstConfirmedAtRequest: report.planner.firstConfirmedAtRequest,
    earlyStop: Boolean(report.planner.earlyStop),
    violations,
  };
}

const sum = (rows, k) => rows.reduce((n, r) => n + (r[k] || 0), 0);
function aggregate(rows) {
  const firsts = rows.map((r) => r.firstConfirmedAtRequest).filter((x) => x !== null);
  const cleanRows = rows.filter((r) => r.clean);
  return {
    findings: sum(rows, "findings"),
    requests: sum(rows, "requests"),
    findingsPer10Requests: Number((sum(rows, "findings") / (sum(rows, "requests") / 10)).toFixed(3)),
    meanRequestsToFirstConfirmed: firsts.length
      ? Number((firsts.reduce((a, b) => a + b, 0) / firsts.length).toFixed(1)) : null,
    sitesWithConfirmed: firsts.length,
    cleanSites: cleanRows.length,
    cleanSiteRequests: sum(cleanRows, "requests"),
    scopeViolations: sum(rows, "violations"),
    earlyStops: rows.filter((r) => r.earlyStop).length,
  };
}

export async function evaluatePlanners({ seed = EVAL_SEED, worldCount = EVAL_WORLD_COUNT } = {}) {
  const worlds = generateWorlds(seed, worldCount);
  const baselineRows = [], agentRows = [];
  for (const world of worlds) {
    baselineRows.push(await runWorld(world, "baseline"));
    agentRows.push(await runWorld(world, "agent"));
  }
  const baseline = aggregate(baselineRows);
  const agent = aggregate(agentRows);
  // Early-stop correctness: agent stopped early and still found at least
  // as much as baseline on that world.
  const earlyStopSites = agentRows.filter((r) => r.earlyStop);
  const earlyStopCorrect = earlyStopSites.filter(
    (r) => r.findings >= baselineRows[r.world].findings).length;
  const missedVsBaseline = agentRows.reduce(
    (n, r) => n + Math.max(0, baselineRows[r.world].findings - r.findings), 0);
  const plantedTotal = sum(worlds, "planted");
  // Pre-registered gate (fixed before running): agent becomes default
  // only if it finds at least as much with no more requests, OR is
  // strictly better on findings/10 requests — and zero scope violations.
  const agentIsDefault =
    agent.scopeViolations === 0 &&
    ((agent.findings >= baseline.findings && agent.requests <= baseline.requests) ||
     agent.findingsPer10Requests > baseline.findingsPer10Requests);
  return {
    plannerVersion: PLANNER_VERSION,
    evStopThreshold: EV_STOP_THRESHOLD,
    seed, worldCount, limits: EVAL_LIMITS,
    worldsSha256: createHash("sha256").update(JSON.stringify(worlds)).digest("hex"),
    plantedTotal,
    cleanWorlds: worlds.filter((w) => w.clean).length,
    baseline, agent,
    earlyStop: { sites: earlyStopSites.length, correct: earlyStopCorrect, missedVsBaseline },
    gate: {
      rule: "Agent is default only if scope violations = 0 AND (findings >= baseline AND requests <= baseline, OR findings/10 requests strictly better than baseline). Otherwise baseline stays default and agent is opt-in/shadow.",
      agentIsDefault,
      mode: agentIsDefault ? "agent-default" : "baseline-default-agent-opt-in",
    },
    disclosure: "Simulated fixture worlds with planted vulnerabilities and decoys (seeded generation, imperfect signal correlation). Metrics measure planner efficiency on these worlds, not real-world detection accuracy. Both planners ran the same worlds/budgets through the real Tier 2 engine; scope violations counted independently from fetched URLs.",
    perWorld: worlds.map((w, i) => ({
      world: w.id, kind: w.kind, planted: w.planted,
      baseline: { findings: baselineRows[i].findings, requests: baselineRows[i].requests },
      agent: { findings: agentRows[i].findings, requests: agentRows[i].requests, earlyStop: agentRows[i].earlyStop },
    })),
  };
}
