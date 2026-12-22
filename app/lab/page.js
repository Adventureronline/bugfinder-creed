export const metadata = { title: "Lab fixtures — BugFinder Creed", robots: { index: false, follow: false } };
export default function Lab() {
  return (<div>
    <p className="badge conf-probable">Lab fixtures · fake data only</p>
    <h1 style={{ fontSize: 40 }}>Deliberately vulnerable test pages</h1>
    <p className="lede">These pages exist so Tier 2 active checks can be proven end-to-end on this host (which is ownership-verified). Every fixture is intentional, labelled and contains only fake data. Each vulnerable page has a fixed twin that must come back clean.</p>
    <div className="card"><h3>Fixtures</h3><ul>
      <li><a href="/lab/search?q=widget">/lab/search?q=</a> — reflected XSS (unescaped) · twin <a href="/lab/search-safe?q=widget">/lab/search-safe</a></li>
      <li><a href="/lab/redirect?next=/lab">/lab/redirect?next=</a> — open redirect · twin <a href="/lab/redirect-safe?next=/lab">/lab/redirect-safe</a></li>
      <li><a href="/lab/item?id=1">/lab/item?id=</a> — SQLi differential (fake) · twin <a href="/lab/item-safe?id=1">/lab/item-safe</a></li>
      <li><span className="mono">/lab/.env</span> — fake exposed env file · twin <span className="mono">/lab/.env-safe</span> (404)</li>
    </ul>
    <p className="muted">Run Tier 2 against <span className="mono">https://bugfinder-creed.vercel.app/lab</span> from the <a href="/tier2">Tier 2 page</a> and the crawl should find these, confirm the vulnerable twins, and leave the fixed twins clean.</p></div>
  </div>);
}
