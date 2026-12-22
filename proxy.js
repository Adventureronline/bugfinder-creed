// Phase 2C: per-request CSP nonce (Next.js 16 proxy convention).
// The nonce is forwarded on the request so Next stamps it onto its
// inline hydration scripts, and returned as an enforcing
// Content-Security-Policy response header — no 'unsafe-inline' scripts.
//
// Excluded: API routes (JSON, no scripts), Next static assets, and
// /lab — the deliberately vulnerable fixtures must stay vulnerable
// twins for Tier 2 proof, so no CSP is imposed there.
import { NextResponse } from "next/server";
import { buildCsp } from "./lib/security-headers.js";

export function proxy(request) {
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
  const csp = buildCsp(nonce, process.env.NODE_ENV === "development");
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);
  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [
    {
      source: "/((?!api|lab|_next/static|_next/image|favicon.ico|icon.svg|\\.well-known).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
