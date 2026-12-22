"use client";
import { use } from "react";
import { useScan, Missing } from "../../../../components/Report.js";
import { PrintReport } from "../../../../components/PrintReport.js";
export default function ScanPrint({ params }) {
  const { id } = use(params); const { scan, missing } = useScan(id);
  if (missing) return <Missing />;
  if (!scan) return <p className="muted">Loading printable report…</p>;
  return <PrintReport report={scan} kind="tier1" />;
}
