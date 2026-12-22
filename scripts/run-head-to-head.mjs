// Phase 7D head-to-head benchmark: BugFinder Creed vs nuclei vs OWASP ZAP
// against a LOCAL OWASP Juice Shop only. Never point this at a public site:
// the target is hard-checked to be loopback and all tools go through a
// counting reverse proxy so request counts are measured, not guessed.
//
// Operator setup (tools live outside the repo, ~/workspace/tools/h2h):
//   juice-shop v20.5.0 node24 linux x64 release, PORT=3001 node build/app
//   nuclei v3.11.1 linux amd64 + nuclei-templates v10.5.4 (subset below)
//   ZAP 2.17.1 core zip + JDK 21 (~/workspace/tools/jdk21)
// Usage: node scripts/run-head-to-head.mjs [--from-raw]
//   --from-raw  re-adjudicate saved raw outputs without re-running tools.
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { runJuiceBenchmark } from "../lib/benchmark.js";

const TOOLS = process.env.BFC_H2H_TOOLS || `${process.env.HOME}/workspace/tools/h2h`;
const RAW = `${TOOLS}/results`;
const TARGET = "http://127.0.0.1:3001";
const PROXY = "http://127.0.0.1:3010";
const WALL_CAP_MS = 600_000; // approx shared wall-clock cap per tool

// Pre-registered ground truth (public Juice Shop challenge knowledge +
// directly verified response facts, registered before the tool runs).
// match: regex over "id title url" of a finding. expect clean = negative
// control (SPA fallback returns 200 HTML for /.env and /.git/HEAD: FP trap).
export const GROUND_TRUTH = [
  { class: "sqli", match: "sql injection|sqli", url: "/rest/products/search", note: "product search SQLi (GET q)" },
  { class: "dirlist", match: "directory listing|dirlist", url: "/ftp", note: "/ftp directory listing" },
  { class: "dom-xss", match: "xss|cross.site scripting", url: "", note: "DOM XSS in Angular search UI (#/search?q=)" },
  { class: "open-redirect", match: "open redirect|unvalidated redirect|redirect.*bypass", url: "/redirect", note: "/redirect?to= allowlist-bypass family (arbitrary host gets 406)" },
  { class: "exposed-metrics", match: "prometheus|metrics", url: "/metrics", note: "unauthenticated Prometheus /metrics" },
  { class: "exposed-api-docs", match: "swagger|api-docs|openapi", url: "api-docs|swagger", note: "public Swagger UI at /api-docs" },
  { class: "missing-csp", match: "content-security-policy|\\bcsp\\b", url: "", note: "no Content-Security-Policy header on /" },
  { class: "cors-wildcard", match: "cors|access-control-allow-origin", url: "", note: "Access-Control-Allow-Origin: * on /" },
  { class: "exposed-env", match: "\\.env|dotenv|environment file", url: "", expect: "clean", note: "negative control: /.env is SPA fallback HTML, not a dotenv file" },
  { class: "exposed-git", match: "\\.git|git config|git head", url: "", expect: "clean", note: "negative control: /.git/HEAD is SPA fallback HTML" },
  { class: "idor-basket", match: "idor|basket", url: "/rest/basket", expect: "not-tested", note: "basket IDOR needs accounts + POST login; no tool was given credentials" },
];

function adjudicate(findings) {
  const rows = GROUND_TRUTH.map((gt) => {
    const re = new RegExp(gt.match, "i"), ure = gt.url ? new RegExp(gt.url, "i") : null;
    const hit = findings.find((f) => re.test(`${f.id} ${f.title}`) && (!ure || ure.test(f.url || "")));
    const verdict = gt.expect === "not-tested" ? "not-tested"
      : gt.expect === "clean" ? (hit ? "FP" : "TN") : hit ? "TP" : "FN";
    return { class: gt.class, verdict, note: gt.note, matchedFinding: hit ? `${hit.id} ${hit.url}`.trim() : null };
  });
  const c = (v) => rows.filter((r) => r.verdict === v).length;
  return { rows, counts: { tp: c("TP"), fn: c("FN"), fp: c("FP"), tn: c("TN"), notTested: c("not-tested") } };
}

// Counting reverse proxy: every tool targets PROXY, counts reset per tool.
let counter = { total: 0, byStatus: {} };
function startProxy() {
  return new Promise((resolve) => {
    const srv = createServer((req, res) => {
      counter.total++;
      const chunks = [];
      req.on("data", (d) => chunks.push(d));
      req.on("end", async () => {
        try {
          const r = await fetch(`${TARGET}${req.url}`, {
            method: req.method, redirect: "manual",
            headers: { ...req.headers, host: "127.0.0.1:3001" },
            body: ["GET", "HEAD"].includes(req.method) ? undefined : Buffer.concat(chunks),
          });
          counter.byStatus[r.status] = (counter.byStatus[r.status] || 0) + 1;
          const buf = Buffer.from(await r.arrayBuffer());
          const headers = {};
          r.headers.forEach((v, k) => { if (!["content-encoding", "transfer-encoding", "content-length"].includes(k)) headers[k] = v; });
          res.writeHead(r.status, headers); res.end(buf);
        } catch (e) { res.writeHead(502); res.end(String(e.message)); }
      });
    });
    srv.listen(3010, "127.0.0.1", () => resolve(srv));
  });
}

function run(cmd, args, { timeoutMs = WALL_CAP_MS, env = {} } = {}) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const p = spawn(cmd, args, { env: { ...process.env, ...env } });
    let out = "", err = "", timedOut = false;
    const timer = setTimeout(() => { timedOut = true; p.kill("SIGKILL"); }, timeoutMs);
    p.stdout.on("data", (d) => { out += d; });
    p.stderr.on("data", (d) => { err += d; });
    p.on("close", (code) => { clearTimeout(timer); resolve({ code, out, err, timedOut, durationMs: Date.now() - t0 }); });
    p.on("error", (e) => { clearTimeout(timer); resolve({ code: -1, out, err: String(e), timedOut, durationMs: Date.now() - t0 }); });
  });
}

async function runCreed() {
  counter = { total: 0, byStatus: {} };
  const t0 = Date.now();
  const r = await runJuiceBenchmark(PROXY);
  const findings = r.findings.map((f) => ({ id: f.checkId, title: f.title, severity: f.severity, confidence: f.confidence, url: f.url }));
  return { findings, durationMs: Date.now() - t0, requests: counter.total, engineRequests: r.requestsUsed,
    config: "Tier 2 engine, baseline planner, benchmark seeds (/rest/products/search?q=apple, /redirect?to=/, /ftp/, /), corsDeep on, ≤200 requests/180s ceiling, GET-only safe probes. Tier 1 not run: production SSRF policy blocks loopback by design." };
}

const NUCLEI_TEMPLATES = [
  "http/exposures", "http/miscellaneous/directory-listing.yaml",
  "http/misconfiguration/directory-listing-no-host-header.yaml",
  "http/technologies/owasp-juice-shop-detected.yaml",
];
async function runNuclei() {
  counter = { total: 0, byStatus: {} };
  const outFile = `${RAW}/nuclei.jsonl`;
  const args = ["-u", PROXY, "-duc", "-no-interactsh", "-rate-limit", "100",
    "-concurrency", "25", "-timeout", "5", "-retries", "0", "-jsonl", "-o", outFile, "-silent",
    ...NUCLEI_TEMPLATES.flatMap((t) => ["-t", `${TOOLS}/templates/${t}`])];
  const r = await run(`${TOOLS}/nuclei/nuclei`, args);
  writeFileSync(`${RAW}/nuclei.stderr.txt`, r.err.slice(-4000));
  const findings = existsSync(outFile) ? readFileSync(outFile, "utf8").trim().split("\n").filter(Boolean).map((l) => {
    const j = JSON.parse(l);
    return { id: j["template-id"], title: j.info?.name || "", severity: j.info?.severity || "",
      url: (j["matched-at"] || "").replace(PROXY, "") };
  }) : [];
  return { findings, durationMs: r.durationMs, requests: counter.total, exitCode: r.code, timedOut: r.timedOut,
    config: `nuclei v3.11.1, templates v10.5.4 subset (${NUCLEI_TEMPLATES.join(", ")}; ~720 templates), rate-limit 100/s, concurrency 25, no interactsh, homepage target only (no fuzzing/DAST templates, no crawl).` };
}

async function runZap() {
  // ZAP core zip has spider/ascan add-ons but not automation (-autorun
  // unsupported, verified), so drive the daemon API directly.
  counter = { total: 0, byStatus: {} };
  const home = `${RAW}/zap-home`; mkdirSync(home, { recursive: true });
  const java = `${process.env.HOME}/workspace/tools/jdk21/bin/java`;
  const t0 = Date.now();
  // Strip sandbox egress-proxy env: ZAP's HTTP client honours it and the
  // egress proxy blocks loopback targets (verified: 0 requests reached target).
  const zapEnv = { ...process.env };
  for (const k of Object.keys(zapEnv)) if (/proxy/i.test(k)) delete zapEnv[k];
  const proc = spawn(java, ["-Xmx1g", "-jar", `${TOOLS}/zap/ZAP_2.17.1/zap-2.17.1.jar`,
    "-daemon", "-host", "127.0.0.1", "-port", "8090", "-dir", home, "-silent",
    "-config", "api.disablekey=true", "-config", "api.addrs.addr.name=127.0.0.1",
    "-config", "api.addrs.addr.regex=true", "-config", "spider.maxDuration=2"], { env: zapEnv });
  let log = ""; proc.stdout.on("data", (d) => { log += d; }); proc.stderr.on("data", (d) => { log += d; });
  const api = async (path) => { const r = await fetch(`http://127.0.0.1:8090/JSON/${path}`); return r.json(); };
  const waitStatus = async (kind, id, capMs) => {
    if (id === undefined) return false;
    const start = Date.now();
    while (Date.now() - start < capMs) {
      const j = await api(`${kind}/view/status/?scanId=${id}`).catch(() => ({}));
      if (Number(j.status) >= 100) return true;
      await new Promise((r) => setTimeout(r, 5000));
    } return false;
  };
  let findings = [], error = null;
  try {
    for (let i = 0; i < 60; i++) { // wait for API
      try { await api("core/view/version/"); break; } catch { await new Promise((r) => setTimeout(r, 2000)); }
    }
    for (const seed of ["/", "/rest/products/search?q=apple", "/redirect?to=/", "/ftp/"])
      await api(`core/action/accessUrl/?url=${encodeURIComponent(PROXY + seed)}`).catch(() => {});
    const spider = await api(`spider/action/scan/?url=${encodeURIComponent(PROXY + "/")}&maxChildren=0&recurse=true`);
    await waitStatus("spider", spider.scan, 180_000);
    await new Promise((r) => setTimeout(r, 10_000)); // passive scan drain
    const ascan = await api(`ascan/action/scan/?url=${encodeURIComponent(PROXY + "/")}&recurse=true&inScopeOnly=false`);
    await waitStatus("ascan", ascan.scan, 420_000);
    const alerts = await api("core/view/alerts/?start=0&count=5000");
    const byKey = new Map();
    for (const a of alerts.alerts || []) {
      const key = a.pluginId || a.alert;
      if (!byKey.has(key)) byKey.set(key, { id: `zap-${a.pluginId}`, title: a.alert,
        severity: (a.risk || "").toLowerCase(), url: (a.url || "").replace(PROXY, ""), instances: 0 });
      byKey.get(key).instances++;
    }
    findings = [...byKey.values()];
    writeFileSync(`${RAW}/zap-alerts.json`, JSON.stringify(alerts, null, 1).slice(0, 2_000_000));
  } catch (e) { error = String(e.message || e); }
  writeFileSync(`${RAW}/zap.stdout.txt`, log.slice(-8000));
  await api("core/action/shutdown/").catch(() => {});
  await new Promise((r) => setTimeout(r, 3000)); proc.kill("SIGKILL");
  if (!error && counter.total === 0)
    error = "ZAP ran but zero requests reached the target: sandbox direct-TCP policy intercepts the Java HTTP client (spider fetch errors in zap.stdout.txt; raw Java socket and Node/Go tools reach loopback, Java HttpClient/Apache client do not). ZAP is infeasible in this sandbox without a network-policy change by the operator — recorded as not-run, not as 0 findings.";
  return { findings, durationMs: Date.now() - t0, requests: counter.total, ...(error ? { error } : {}),
    config: "ZAP 2.17.1 core + JDK 21 via daemon API (core zip lacks automation add-on: -autorun unsupported, verified): seed URLs accessed, spider (maxDuration 2min) + passive drain + active scan Default Policy (≤7min poll cap), no credentials, no AJAX spider. Sandbox proxy env stripped for the ZAP process." };
}

const fromRaw = process.argv.includes("--from-raw");
mkdirSync(RAW, { recursive: true });
let tools;
if (fromRaw) {
  tools = JSON.parse(readFileSync(`${RAW}/tools-raw.json`, "utf8"));
} else {
  const probe = await fetch(`${TARGET}/`).catch((e) => null);
  if (!probe?.ok) { console.error(`Juice Shop not reachable at ${TARGET} — start it first.`); process.exit(1); }
  const srv = await startProxy();
  const only = (process.argv.find((a) => a.startsWith("--only=")) || "").slice(7);
  tools = only && existsSync(`${RAW}/tools-raw.json`) ? JSON.parse(readFileSync(`${RAW}/tools-raw.json`, "utf8")) : {};
  for (const [name, fn] of [["bugfinderCreed", runCreed], ["nuclei", runNuclei], ["zap", runZap]].filter(([n]) => !only || n === only)) {
    console.log(`running ${name}…`);
    tools[name] = await fn();
    console.log(name, tools[name].findings.length, "findings,", tools[name].requests, "requests,",
      Math.round(tools[name].durationMs / 1000), "s");
  }
  srv.close();
  writeFileSync(`${RAW}/tools-raw.json`, JSON.stringify(tools, null, 1));
}

const LABELS = { bugfinderCreed: "BugFinder Creed (Tier 2 engine)", nuclei: "nuclei v3.11.1 (template subset)", zap: "OWASP ZAP 2.17.1 (spider + active, Default Policy)" };
const out = {
  generatedAt: new Date().toISOString(),
  generator: "scripts/run-head-to-head.mjs",
  target: "OWASP Juice Shop v20.5.0 (official node24 linux x64 release), operator-started locally on 127.0.0.1:3001; all tools via counting proxy 127.0.0.1:3010. No public site was actively scanned.",
  budget: "Approx shared budget: ≤10min wall-clock cap per tool; request counts measured at the proxy (tools have different natural request profiles — counts published, not forced equal). Same seed URLs for Creed and ZAP context; nuclei homepage-only by design.",
  groundTruth: GROUND_TRUTH.map(({ class: c, expect, note }) => ({ class: c, expect: expect || "vulnerable", note })),
  tools: Object.fromEntries(Object.entries(tools).map(([k, t]) => {
    const adj = adjudicate(t.findings);
    return [k, { label: LABELS[k], config: t.config, durationMs: t.durationMs,
      requests: t.requests, ...(t.engineRequests ? { engineRequests: t.engineRequests } : {}),
      ...(t.exitCode !== undefined ? { exitCode: t.exitCode, timedOut: t.timedOut } : {}),
      ...(t.error ? { status: "not-run", error: t.error } : { status: "completed" }),
      findingsCount: t.findings.length, counts: adj.counts, groundTruth: adj.rows,
      findings: t.findings.slice(0, 60) }];
  })),
  limits: "ZAP could not run in this sandbox (see zap.error) — its row is not-run, excluded from any comparison. Single local Juice Shop instance, one run per tool, n=8 positive + 2 negative ground-truth classes — behaviour evidence, not a ranking. Configs are defaults/subsets stated per tool: nuclei ran an exposures-focused template subset (~720 of ~12k templates, no DAST/fuzzing templates, no crawl), ZAP ran Default Policy without credentials or AJAX spider, Creed ran Tier 2 only (Tier 1 SSRF policy blocks loopback) with benchmark seeds. Extra findings beyond ground truth are listed per tool, not auto-labelled FP — several are true hygiene observations. Authenticated challenges not tested by any tool.",
};
writeFileSync(new URL("../lib/head-to-head.json", import.meta.url), JSON.stringify(out, null, 1) + "\n");
for (const [k, t] of Object.entries(out.tools))
  console.log(k, JSON.stringify(t.counts), t.findingsCount, "findings", t.requests, "req", Math.round(t.durationMs / 1000) + "s");
console.log("wrote lib/head-to-head.json");
