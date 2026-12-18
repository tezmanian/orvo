import type { NextConfig } from 'next';
import { resolveApiUrl } from './src/lib/api-url';

const nextConfig: NextConfig = {
  poweredByHeader: false,
  reactStrictMode: true,
  // Single origin for the browser: `/api/*` is proxied to the API. The Origin and
  // Cookie headers are passed through unchanged (the API checks Origin against
  // ORVO_WEB_ORIGIN). ORVO_API_URL is read on the server only.
  async rewrites() {
    return [{ source: '/api/:path*', destination: `${resolveApiUrl()}/api/:path*` }];
  },
};

export default nextConfig;
