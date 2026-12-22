// Own-app hardening (Phase 2C): enforcing CSP with a per-request nonce
// (set by proxy.js) so Next.js inline hydration scripts run without
// 'unsafe-inline' in script-src. Inline style ATTRIBUTES still need
// style-src 'unsafe-inline'; that does not permit script execution.
// 'unsafe-eval' is development-only (HMR); production never gets it.
export function buildCsp(nonce, isDev = false) {
  const directives = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${isDev ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'self'",
    "frame-src 'none'",
    "worker-src 'self' blob:",
    "manifest-src 'self'",
  ];
  return directives.join("; ");
}
