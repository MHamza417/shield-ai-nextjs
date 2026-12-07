
import type { NextConfig } from "next";

const config: NextConfig = {
  // Generate a standalone production server
  output: "standalone",

  // Ensure Next.js uses the frontend folder as its root
  outputFileTracingRoot: process.cwd(),

  turbopack: {
    root: process.cwd(),
  },

  // Existing application settings
  poweredByHeader: false,
  trailingSlash: true,
  serverExternalPackages: [],

  // Security headers
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          {
            key: "X-Content-Type-Options",
            value: "nosniff",
          },
          {
            key: "X-Frame-Options",
            value: "DENY",
          },
          {
            key: "Referrer-Policy",
            value: "same-origin",
          },
          {
            key: "Permissions-Policy",
            value: "camera=(), microphone=(), geolocation=()",
          },
          {
            key: "Cache-Control",
            value: "no-store",
          },
        ],
      },
    ];
  },
};

export default config;
