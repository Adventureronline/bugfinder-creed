// Lab fixtures (slice 4): deliberately vulnerable test pages with fake
// data only, so Tier 2 checks can be proven end-to-end on our own verified
// host. Each vulnerable fixture has a fixed twin. These are intentional,
// labelled, noindexed, and contain no real data or secrets.
export const LAB_HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "x-robots-tag": "noindex, nofollow",
  "cache-control": "no-store",
};
export function labPage(title, inner) {
  return `<!doctype html><html><head><title>${title} — BugFinder Creed lab fixture</title><meta name="robots" content="noindex,nofollow"></head><body><p><strong>BugFinder Creed lab fixture</strong> — deliberately vulnerable test page, fake data only, no real users.</p>${inner}</body></html>`;
}
export function escapeHtml(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
