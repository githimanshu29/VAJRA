import path from 'node:path';
import type { NextConfig } from 'next';

const isDev = process.env['NODE_ENV'] !== 'production';

const securityHeaders = [
  {
    key: 'Content-Security-Policy',
    value: [
      "default-src 'self'",
      `script-src 'self' 'unsafe-inline'${isDev ? " 'unsafe-eval'" : ''}`,
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: blob:",
      "font-src 'self' data:",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "object-src 'none'",
    ].join('; '),
  },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'Referrer-Policy', value: 'no-referrer' },
  {
    key: 'Permissions-Policy',
    value: 'camera=(), microphone=(), geolocation=(), browsing-topics=()',
  },
];

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  devIndicators: false,
  allowedDevOrigins: ['127.0.0.1'],
  agentRules: false,
  experimental: {
    agentUpgrade: false,
  },
  outputFileTracingRoot: path.join(process.cwd(), '..', '..'),
  transpilePackages: ['three'],
  serverExternalPackages: [
    '@vajra/sdk',
    '@vajra/shared-types',
    '@vajra/pii-engine',
    '@vajra/vault',
    '@vajra/warden',
  ],
  headers() {
    return Promise.resolve([
      {
        source: '/:path*',
        headers: securityHeaders,
      },
      {
        source: '/api/vajra/:path*',
        headers: [{ key: 'Cache-Control', value: 'no-store, max-age=0' }],
      },
    ]);
  },
};

export default nextConfig;
