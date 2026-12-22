"use client";
import { use, useState } from "react";
import { useScan, Tabs, Missing, FindingCard } from "../../../../components/Report.js";
import { BountyExportButtons } from "../../../../components/GroundedReport.js";
export default function Findings({ params }) {
  const { id } = use(params); const { scan, missing } = useScan(id);
  const [filter, setFilter] = useState("all");
  if (missing) return <Missing />; if (!scan) return <p className="muted">Loading…</p>;
  const list = scan.findings.filter((f) => filter === "all" || f.confidence === filter || f.severity === filter);
  return (<div><h1 style={{ fontSize: 34 }}>Findings</h1><p className="mono muted">{scan.target.finalUrl}</p>
    <Tabs id={id} on="findings" />
    <div className="tabs">{["all","confirmed","probable","candidate","informational","high","medium","low"].map((f) =>
      <a key={f} href="#" className={filter === f ? "on" : ""} onClick={(e) => { e.preventDefault(); setFilter(f); }}>{f}</a>)}</div>
    <BountyExportButtons report={scan} />
    {list.length ? list.map((f) => <FindingCard key={f.fingerprint + f.id} f={f} />)
      : <div className="card">No findings in this filter. That means no findings from these checks — not that the site is secure.</div>}
  </div>);
}
