import "./globals.css";
import { headers } from "next/headers";
export const metadata = { title: "BugFinder Creed — evidence-first passive security assessment", description: "Paste a URL, get evidence-backed Tier-1 passive findings with confidence classes, coverage and negative results. No demo score.", openGraph: { title: "BugFinder Creed", description: "Evidence-first passive security assessment. No demo score.", type: "website" } };
export default async function RootLayout({ children }) {
  // Phase 2C CSP nonce: reading headers opts every page into dynamic
  // rendering so Next stamps the per-request nonce (set by proxy.js)
  // onto its inline hydration scripts. Without this, prerendered HTML
  // would carry no nonce and the enforcing CSP would block hydration.
  await headers();
  return (<html lang="en"><body>
    <header className="top"><a className="brand" href="/">⚔ BugFinder <span>Creed</span></a>
      <nav><a href="/">Scan</a><a href="/monitor">Monitor</a><a href="/verify">Verify</a><a href="/tier2">Tier 2</a><a href="/jwt">JWT</a><a href="/developers">Developers</a><a href="/batch">Batch</a><a href="/workspaces">Workspaces</a><a href="/method">Method</a><a href="/eval">Eval</a><a href="/models">Models</a>
      <a href="https://github.com/Adventureronline/bugfinder-creed" target="_blank" rel="noreferrer">GitHub</a></nav></header>
    <main>{children}</main>
    <footer>Tier 1 passive for any URL; Tier 2 active checks only on ownership-verified hosts. A clean report means “no findings from these checks”, never “this site is secure”. Only test systems you own or are authorized to test.</footer>
  </body></html>);
}
