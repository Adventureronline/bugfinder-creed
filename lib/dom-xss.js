// DOM XSS static analysis (Phase 3B): source -> sink tracing inside one
// fetched JS bundle, no execution. This is deliberately a simple
// intra-bundle dataflow (assignment tracking over statements), not a
// full AST/taint engine: it catches the common shape
//   const q = location.hash; el.innerHTML = q;
// and the direct shape el.innerHTML = location.search, and stays quiet
// for textContent assignments and DOMPurify/sanitizer-wrapped flows.
// Findings are CANDIDATE only — a static flow is not proof the sink is
// reachable with attacker data in the real page (that was the Juice
// Shop DOM-XSS FN in Phase 3A: server canary cannot see it, static
// analysis can at least point at it).
import { finding, truncate } from "./checks.js";
import { redactSecrets } from "./redact.js";

const SOURCES = [
  { label: "location.hash", re: /\b(?:window\.|document\.)?location\.hash\b/ },
  { label: "location.search", re: /\b(?:window\.|document\.)?location\.search\b/ },
  { label: "location.href", re: /\b(?:window\.|document\.)?location\.href\b/ },
  { label: "document.URL", re: /\bdocument\.URL\b/ },
  { label: "document.documentURI", re: /\bdocument\.documentURI\b/ },
  { label: "document.referrer", re: /\bdocument\.referrer\b/ },
  { label: "URLSearchParams.get", re: /\bURLSearchParams\s*\([^)]*\)\s*\.get\s*\(/ },
  { label: "postMessage event.data", re: /\b(?:event|e|evt|msg|message)\.data\b/ },
  { label: "window.name", re: /\bwindow\.name\b/ },
];

// Sink patterns capture the assigned/passed expression in group 1 when
// possible so taint can be checked on the value, not the whole line.
const SINKS = [
  { label: "innerHTML assignment", re: /\.innerHTML\s*\+?=\s*([^;]+)/ },
  { label: "outerHTML assignment", re: /\.outerHTML\s*\+?=\s*([^;]+)/ },
  { label: "insertAdjacentHTML", re: /\.insertAdjacentHTML\s*\(\s*[^,]+,\s*([^)]+)\)/ },
  { label: "document.write", re: /\bdocument\.write(?:ln)?\s*\(\s*([^)]+)\)/ },
  { label: "eval", re: /\beval\s*\(\s*([^)]+)\)/ },
  { label: "setTimeout(string)", re: /\bsetTimeout\s*\(\s*(['"`][^)]*|[^,)]+)\s*[,)]/ },
  { label: "new Function", re: /\bnew\s+Function\s*\(\s*([^)]+)\)/ },
  { label: "jQuery .html()", re: /\.html\s*\(\s*([^)]+)\)/ },
];

const SANITIZER = /\b(?:DOMPurify\.sanitize|sanitizeHtml|sanitizeHTML|escapeHtml|escapeHTML|encodeHTML|textContent)\s*\(/;
const ASSIGNMENT = /^(?:var|let|const)?\s*([A-Za-z_$][\w$]*)\s*(?:\+=|=)\s*(.+)$/s;

function sourceIn(expr) {
  for (const s of SOURCES) if (s.re.test(expr)) return s.label;
  return null;
}
function taintedVarIn(expr, tainted) {
  for (const name of tainted.keys())
    if (new RegExp(`\\b${name.replace(/\$/g, "\\$")}\\b`).test(expr)) return name;
  return null;
}

// Split into statements on ; and newlines. Minified bundles keep
// statement boundaries at ; mostly; template literals containing ;
// can split early — acceptable for candidate-level analysis, and the
// evidence snippet shows exactly what matched.
function statements(code) {
  return String(code || "")
    .split(/;|\n/)
    .map((s) => s.trim())
    .filter((s) => s.length > 2 && s.length < 4000);
}

// analyzeDomXss(code) -> [{ source, sink, variable, evidence }]
export function analyzeDomXss(code, { maxFlows = 5 } = {}) {
  const stmts = statements(code);
  const flows = [];
  const seen = new Set();
  // Two passes so a sink that textually precedes its assignment in a
  // hoisted/minified bundle still resolves; taint only grows.
  const tainted = new Map(); // var -> source label
  for (let pass = 0; pass < 2; pass++) {
    for (const stmt of stmts) {
      const assign = stmt.match(ASSIGNMENT);
      if (assign && !/[=!<>]=/.test(stmt.slice(0, assign[1].length + 8))) {
        const [, name, expr] = assign;
        const isSinkAssign = /\.(?:innerHTML|outerHTML|textContent)\s*\+?=/.test(stmt);
        if (!isSinkAssign && !SANITIZER.test(expr)) {
          const src = sourceIn(expr);
          const via = src ? null : taintedVarIn(expr, tainted);
          if (src) tainted.set(name, src);
          else if (via) tainted.set(name, tainted.get(via));
        } else if (SANITIZER.test(expr)) {
          tainted.delete(name); // re-assignment through a sanitizer cleans it
        }
      }
      if (pass === 0) continue; // collect taint first, report on pass 2
      for (const sink of SINKS) {
        const m = stmt.match(sink.re);
        if (!m) continue;
        const expr = (m[1] || "").trim();
        if (!expr || SANITIZER.test(expr)) continue;
        // setTimeout(fn) with a function reference is not a string sink.
        if (sink.label === "setTimeout(string)" && !/^['"`]/.test(expr) &&
            !sourceIn(expr) && !taintedVarIn(expr, tainted)) continue;
        const src = sourceIn(expr);
        const via = src ? null : taintedVarIn(expr, tainted);
        if (!src && !via) continue;
        const source = src || tainted.get(via);
        const evidence = truncate(redactSecrets(stmt.replace(/\s+/g, " ")), 180);
        const key = `${source}|${sink.label}|${evidence}`;
        if (seen.has(key)) continue;
        seen.add(key);
        flows.push({ source, sink: sink.label, variable: via || null, evidence });
        if (flows.length >= maxFlows) return flows;
      }
    }
  }
  return flows;
}

export function domXssFindings(code, bundleUrl) {
  return analyzeDomXss(code).map((flow) => finding({
    checkId: "dom.xss.candidate",
    title: `Possible DOM XSS: ${flow.source} flows into ${flow.sink}`,
    cwe: "CWE-79", severity: "medium", confidence: "candidate", url: bundleUrl,
    evidence: `Static source->sink trace in fetched bundle ${truncate(bundleUrl, 120)}: ` +
      `${flow.source}${flow.variable ? ` via variable "${flow.variable}"` : ""} -> ${flow.sink}. ` +
      `Snippet: ${flow.evidence}. No JavaScript was executed; reachability with attacker-controlled ` +
      `data is not proven — verify in a browser before submitting.`,
    impact: "If reachable, attacker-controlled URL/message data executes as script in the victim's session on this origin.",
    remediation: "Use textContent for untrusted data, or sanitize with DOMPurify before any HTML sink; add Trusted Types where possible.",
    bountyEligibility: "needs-validation",
  }));
}
