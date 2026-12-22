// Headless DOM execution runner (Phase 4A) — RUNNER-SIDE ONLY.
//
// The hosted app cannot run a real browser on free-tier serverless and
// must never fake execution, so DOM XSS execution proof happens here:
// on the hunter's own machine, with a browser THEY installed. We use
// playwright-core (no bundled browser download) driving system Chrome
// (channel "chrome") or BFC_CHROME_PATH. If playwright-core is absent
// we skip with install instructions — we never auto-download anything.
//
// Every navigation is scope-checked with the same program-scope
// decider as the engine, and page subresource requests to out-of-scope
// hosts are aborted via request routing. Pages/time are capped.
import { mkdir } from "node:fs/promises";
import {
  makeCanaryToken, canaryInitScript, buildInjectionUrls, domExecVerdict,
  domExecFindings, DOM_EXEC_MAX_PAGES, DOM_EXEC_TIMEOUT_MS,
} from "../lib/dom-exec.js";

export const PLAYWRIGHT_INSTALL =
  "DOM execution proof needs playwright-core + your installed Chrome (never auto-downloaded):\n" +
  "  npm install --save-dev playwright-core\n" +
  "  # uses system Google Chrome via channel \"chrome\"; or set BFC_CHROME_PATH=/path/to/chrome\n" +
  "Static DOM analysis (--dom-xss) still runs without it; findings stay candidate.";

export async function detectPlaywright(importer = (name) => import(name)) {
  for (const name of ["playwright-core", "playwright"]) {
    try {
      const mod = await importer(name);
      if (mod?.chromium) return { available: true, module: name, chromium: mod.chromium };
    } catch { /* not installed — try next, then skip honestly */ }
  }
  return { available: false, module: null, chromium: null, instructions: PLAYWRIGHT_INSTALL };
}

// runDomExec({ target, sources, scopeDecider, browserFactory?,
//   importer?, identification?, screenshotDir?, maxPages?, timeoutMs?,
//   token?, log? }) -> { skipped, reason?, instructions?, token,
//   results[], findings[], skippedSources[], pagesVisited }
// browserFactory injectable for tests: async () => playwright-like
// browser { newContext(opts) -> { addInitScript, newPage, close } }.
export async function runDomExec(opts = {}) {
  const log = opts.log || (() => {});
  const token = opts.token || makeCanaryToken();
  const maxPages = Math.min(opts.maxPages || DOM_EXEC_MAX_PAGES, DOM_EXEC_MAX_PAGES);
  const timeoutMs = opts.timeoutMs || DOM_EXEC_TIMEOUT_MS;
  const { urls, skipped, truncated } = buildInjectionUrls(opts.target, {
    sources: opts.sources, token, maxPages,
  });

  // Scope gate before any browser launch: denied URLs never navigate.
  const allowed = [];
  const denied = [];
  for (const u of urls) {
    const d = opts.scopeDecider ? opts.scopeDecider(u.url) : { allowed: true, reasons: [] };
    if (d.allowed) allowed.push(u);
    else denied.push({ ...u, reasons: d.reasons });
  }
  if (!allowed.length)
    return { skipped: true, reason: "All DOM-exec injection URLs were denied by the program scope gate; zero navigations.",
      token, results: [], findings: [], skippedSources: skipped, denied, pagesVisited: 0 };

  let browser;
  if (opts.browserFactory) {
    browser = await opts.browserFactory();
  } else {
    const det = await detectPlaywright(opts.importer);
    if (!det.available) {
      log(`DOM exec skipped: playwright-core not installed. ${PLAYWRIGHT_INSTALL}`);
      return { skipped: true, reason: "playwright-core not installed; execution proof not run (static candidates unchanged).",
        instructions: PLAYWRIGHT_INSTALL, token, results: [], findings: [],
        skippedSources: skipped, denied, pagesVisited: 0 };
    }
    const launchOpts = { headless: true };
    if (process.env.BFC_CHROME_PATH) launchOpts.executablePath = process.env.BFC_CHROME_PATH;
    else launchOpts.channel = "chrome";
    try {
      browser = await det.chromium.launch(launchOpts);
    } catch (e) {
      return { skipped: true,
        reason: `Chrome launch failed (${String(e.message || e).slice(0, 160)}). Install Google Chrome or set BFC_CHROME_PATH.`,
        instructions: PLAYWRIGHT_INSTALL, token, results: [], findings: [],
        skippedSources: skipped, denied, pagesVisited: 0 };
    }
  }

  const results = [];
  try {
    const context = await browser.newContext({
      userAgent: opts.identification?.userAgent,
      extraHTTPHeaders: opts.identification?.headers || {},
    });
    await context.addInitScript(canaryInitScript(token));
    for (const item of allowed) {
      const page = await context.newPage();
      const dialogs = [];
      const consoleErrors = [];
      page.on?.("dialog", async (d) => { dialogs.push(d.message?.() || "dialog"); await d.dismiss?.().catch(() => {}); });
      page.on?.("console", (m) => { if (m.type?.() === "error") consoleErrors.push(String(m.text?.() || "").slice(0, 160)); });
      // Abort subresource requests the scope gate denies (off-scope
      // hosts, denylisted paths). data:/blob: are not network egress.
      if (page.route && opts.scopeDecider) {
        await page.route("**/*", (route) => {
          const reqUrl = route.request().url();
          if (/^(data|blob|about):/.test(reqUrl)) return route.continue();
          return opts.scopeDecider(reqUrl).allowed ? route.continue() : route.abort();
        });
      }
      let navError = null;
      try {
        await page.goto(item.url, { waitUntil: "load", timeout: timeoutMs });
        await page.waitForTimeout?.(750); // let hash/search handlers run
      } catch (e) {
        navError = String(e.message || e).slice(0, 160);
      }
      let events = [];
      let markerInDom = false;
      try {
        const state = await page.evaluate((tok) => ({
          events: window.__bfcEvents || [],
          marker: Boolean(document.querySelector(`bfc-canary[data-bfc-token="${tok}"]`)),
        }), token);
        events = state?.events || [];
        markerInDom = Boolean(state?.marker);
      } catch { /* page crashed/closed: inconclusive, recorded below */ }
      let screenshot = null;
      if (opts.screenshotDir && page.screenshot) {
        await mkdir(opts.screenshotDir, { recursive: true }).catch(() => {});
        screenshot = `${opts.screenshotDir}/dom-exec-${results.length + 1}.png`;
        await page.screenshot({ path: screenshot }).catch(() => { screenshot = null; });
      }
      const { verdict, reason } = domExecVerdict({ token, events, markerInDom, dialogs });
      results.push({ ...item, verdict, reason, events, markerInDom, dialogs,
        consoleErrors: consoleErrors.slice(0, 3), navError, screenshot });
      log(`DOM exec ${item.injectionPoint}: ${verdict} (${item.url.slice(0, 100)})`);
      await page.close?.().catch(() => {});
      if (verdict === "confirmed") break; // one proof is enough; stop touching the target
    }
    await context.close?.().catch(() => {});
  } finally {
    await browser.close?.().catch(() => {});
  }

  return { skipped: false, token, results, findings: domExecFindings(results, token),
    skippedSources: skipped, denied, truncated, pagesVisited: results.length };
}
