// Phase 7A coverage ledger: one structured account of what the run
// actually saw and did — surface discovered vs inspected, auth vs
// unauthenticated reach, checks run/skipped/blocked/inconclusive,
// and explicit blind spots. Built from engine counters/trace only;
// "not checked" is a first-class result, never silently clean.

export function buildCoverageLedger({
  crawl = {}, candidates = [], outcomes = {}, stats = {},
  checksOpt = {}, advanced = {}, dropped = 0, stoppedEarly = null,
  scopeDenials = 0, requestsUsed = 0, requestBudget = 0,
  authCrawl = null, authzMatrix = null, replay = null,
} = {}) {
  const byType = {};
  for (const c of candidates) byType[c.type] = (byType[c.type] || 0) + 1;
  const checks = [];
  const types = new Set([...Object.keys(byType), ...Object.keys(outcomes),
    ...Object.keys(checksOpt).filter((k) => checksOpt[k])]);
  for (const type of [...types].sort()) {
    const o = outcomes[type] || {};
    const proposed = byType[type] || 0;
    const run = (o.finding || 0) + (o.clean || 0) + (o.inconclusive || 0);
    checks.push({
      type, proposed, run,
      findings: o.finding || 0, clean: o.clean || 0,
      inconclusive: o.inconclusive || 0, skipped: o.skipped || 0,
      notRun: Math.max(0, proposed - run - (o.skipped || 0)),
      tested: stats[type]?.tested ?? null,
    });
  }
  const blindSpots = [];
  if (crawl.truncatedUrls > 0)
    blindSpots.push(`${crawl.truncatedUrls} discovered URL(s) not visited (crawl page/budget cap).`);
  if (!advanced?.authFlow && !authCrawl)
    blindSpots.push("Authenticated surface not crawled statefully (enable auth flow + auth crawl, or supply test-account headers).");
  if (authCrawl?.sessionExpired?.length)
    blindSpots.push(`Session expired mid-crawl for ${authCrawl.sessionExpired.join(", ")}; later routes for that identity are unauthenticated evidence only.`);
  if (!authzMatrix)
    blindSpots.push("Authorization matrix not run: object-level access per identity (unauth/A/B) unproven beyond any IDOR pairs supplied.");
  if (dropped > 0)
    blindSpots.push(`${dropped} proposed check-instance(s) dropped by the scope gate before execution.`);
  if (scopeDenials > 0)
    blindSpots.push(`${scopeDenials} in-run request(s) denied by scope (redirects/paths leaving verified scope).`);
  if (stoppedEarly)
    blindSpots.push(`Run stopped early: ${stoppedEarly}. Unrun checks are unknown, not clean.`);
  const notRun = checks.filter((c) => c.notRun > 0);
  if (notRun.length)
    blindSpots.push(`Check instances proposed but not run: ${notRun.map((c) => `${c.type} x${c.notRun}`).join(", ")} (caps/budget/planner).`);
  const inconclusive = checks.filter((c) => c.inconclusive > 0);
  if (inconclusive.length)
    blindSpots.push(`Inconclusive check instances: ${inconclusive.map((c) => `${c.type} x${c.inconclusive}`).join(", ")} — neither finding nor clean.`);
  blindSpots.push("No JavaScript execution in the hosted engine: client-rendered routes and DOM behaviour beyond static analysis are unseen (runner --dom-exec covers canary execution only).");
  blindSpots.push("Business-logic flaws outside designated workflows/object pairs, and roles beyond the supplied test accounts, are not covered.");

  return {
    surface: {
      pagesCrawled: crawl.pages || 0,
      urlsDiscovered: (crawl.pages || 0) + (crawl.truncatedUrls || 0),
      paramsFound: crawl.paramsFound || 0,
      getForms: crawl.getForms || 0,
      postFormsRecordedNotSubmitted: crawl.postForms || 0,
      seeds: advanced?.seeds || null,
    },
    identityReach: authCrawl ? {
      profiles: authCrawl.profiles.map((p) => ({
        identity: p.identity, routesVisited: p.routes.length,
        authenticatedRoutes: p.authenticatedRoutes.length,
        sessionExpired: p.sessionExpired,
      })),
      onlyAuthenticated: authCrawl.onlyAuthenticated || [],
      onlyUnauthenticated: authCrawl.onlyUnauthenticated || [],
    } : null,
    checks,
    totals: {
      proposed: checks.reduce((n, c) => n + c.proposed, 0),
      run: checks.reduce((n, c) => n + c.run, 0),
      skipped: checks.reduce((n, c) => n + c.skipped, 0),
      inconclusive: checks.reduce((n, c) => n + c.inconclusive, 0),
      scopeBlockedProposals: dropped,
      scopeDeniedRequests: scopeDenials,
      requestsUsed, requestBudget,
      replayEntries: replay?.total ?? null,
    },
    blindSpots,
  };
}
