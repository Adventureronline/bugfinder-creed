"use client";
import { use, useEffect, useState } from "react";
import { Tier2Report } from "../../../components/Tier2Report.js";
export default function Tier2ReportPage({ params }) {
  const { id } = use(params);
  const [report, setReport] = useState(null);
  const [missing, setMissing] = useState(false);
  useEffect(() => {
    (async () => {
      try {
        const r = await fetch(`/api/tier2/${encodeURIComponent(id)}`);
        if (r.ok) { setReport(await r.json()); return; }
      } catch {}
      setMissing(true);
    })();
  }, [id]);
  if (missing) return (<div className="card"><h2>Tier 2 report not found</h2>
    <p className="muted">This report is not stored server-side. Run Tier 2 again from the <a href="/tier2">Tier 2 page</a>.</p></div>);
  if (!report) return <p className="muted">Loading Tier 2 report…</p>;
  return (<div><p className="badge conf-confirmed">Tier 2 · active · verified host</p>
    <Tier2Report report={report} /></div>);
}
