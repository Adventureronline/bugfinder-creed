// Phase 7B clickjacking lab: frames the vulnerable lab page (served
// with frame-ancestors *) so the framing is visible in-browser; the
// safe twin (/lab/audit7b-safe/frame) sends frame-ancestors 'self'
// + X-Frame-Options SAMEORIGIN and refuses cross-origin framing.
export default function FrameTestPage() {
  return (
    <main>
      <h1>Lab frame test (Phase 7B)</h1>
      <p className="muted">
        Below is <span className="mono">/lab/audit7b/frame</span> in an
        iframe — it is served with{" "}
        <span className="mono">frame-ancestors *</span>, so any origin
        can frame it (clickjacking shape). The safe twin{" "}
        <span className="mono">/lab/audit7b-safe/frame</span> sends{" "}
        <span className="mono">frame-ancestors &apos;self&apos;</span> and
        refuses cross-origin framing.
      </p>
      <iframe src="/lab/audit7b/frame" title="Vulnerable lab frame"
        width="480" height="160" />
    </main>
  );
}
