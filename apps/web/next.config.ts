import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  poweredByHeader: false,
  reactStrictMode: true,
  // Self-contained server for the container image (deploy/, ADR 0014).
  output: 'standalone',
  // Single origin for the browser: `/api/*` is proxied to the API by the route
  // handler in src/app/api/[...path] (src/lib/api-proxy.ts). It is NOT a
  // `rewrites()` entry: Next.js evaluates rewrites at build time, which would
  // bake ORVO_API_URL into the image. The Origin and Cookie headers are passed
  // through unchanged (the API checks Origin against ORVO_WEB_ORIGIN).
  // SSE (container logs) is streamed through unbuffered, see ARCHITECTURE.md,
  // "Docker page (web)".
};

export default nextConfig;
