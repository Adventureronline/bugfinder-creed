"use client";
import { use, useEffect, useState } from "react";
import { PrintReport } from "../../../../components/PrintReport.js";
export default function Tier2Print({ params }) {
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
    <p className="muted">This report is not stored server-side, so there is nothing to print.</p></div>);
  if (!report) return <p className="muted">Loading printable report…</p>;
  return <PrintReport report={report} kind="tier2" />;
}
