"use client";
import { useMemo, useState } from "react";
import { generateGroundedReport } from "../lib/report-gen.js";
import { exportBountyReport, bountyExportSummary } from "../lib/bounty-export.js";
import { download } from "./Report.js";

// Render a grounded sentence with citation chips: [F:<id>] links to the
// finding card anchor on the same page; [coverage]/[method] are labels.
function Sentence({ text }) {
  const parts = String(text).split(/(\[(?:F:[^\]]+|coverage|method)\])/g);
  return (<span>{parts.map((part, i) => {
    const m = part.match(/^\[F:([^\]]+)\]$/);
    if (m) return <a key={i} className="badge" href={`#finding-${m[1]}`}>{m[1]}</a>;
    if (part === "[coverage]" || part === "[method]")
      return <span key={i} className="badge">{part.slice(1, -1)}</span>;
    return <span key={i}>{part}</span>;
  })}{" "}</span>);
}

export function GroundedReport({ report }) {
  const [open, setOpen] = useState(false);
  const gen = useMemo(() => generateGroundedReport(report), [report]);
  return (<div className="card">
    <h3>Grounded report</h3>
    <p className="muted small">Narrative generated from this report only — every factual sentence
      carries citations and passed the grounded-report validator
      ({gen.validation.kept} sentences kept, {gen.validation.dropped.length} dropped).
      Generator: {gen.generator}.</p>
    <p>
      <button className="btn ghost" onClick={() => setOpen(!open)}>
        {open ? "Hide grounded report" : "Show grounded report"}</button>{" "}
      <button className="btn ghost" onClick={() =>
        download(`bugfinder-grounded-${report.id || "report"}.md`, gen.markdown, "text/markdown")}>
        Download grounded Markdown</button>
    </p>
    {open && gen.sections.map((section) => (
      <div key={section.id}>
        <h4>{section.title}</h4>
        <p>{section.sentences.map((s, i) => <Sentence key={i} text={s} />)}</p>
      </div>))}
    {open && gen.validation.dropped.length > 0 && (
      <p className="muted small">Validator dropped {gen.validation.dropped.length} sentence(s):{" "}
        {gen.validation.dropped.map((d) => d.reasons.join("; ")).join(" · ")}</p>)}
  </div>);
}

export function BountyExportButtons({ report }) {
  const s = bountyExportSummary(report);
  return (<div className="card">
    <h3>Bounty export (drafts)</h3>
    <p className="muted small">
      {s.confirmed.length} confirmed finding(s) in the submittable section
      {s.probable.length ? `, ${s.probable.length} probable behind a “needs manual confirmation” watermark` : ""}
      {s.excluded.length ? `, ${s.excluded.length} candidate/informational excluded` : ""}.
      Evidence is redacted. <strong>These are local drafts for human review — BugFinder Creed
      never auto-submits anywhere.</strong> Check the program&apos;s scope and
      automated-scanning rules yourself before submitting; in-scope does not mean scanner-allowed.</p>
    <p>
      <button className="btn ghost" onClick={() =>
        download(`bugfinder-hackerone-draft-${report.id || "report"}.md`,
          exportBountyReport(report, "hackerone"), "text/markdown")}>
        Download HackerOne-style draft</button>{" "}
      <button className="btn ghost" onClick={() =>
        download(`bugfinder-bugcrowd-draft-${report.id || "report"}.md`,
          exportBountyReport(report, "bugcrowd"), "text/markdown")}>
        Download Bugcrowd-style draft</button>
    </p>
  </div>);
}
