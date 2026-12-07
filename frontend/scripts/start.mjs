process.env.HOSTNAME = process.env.FRONTEND_HOST || "127.0.0.1";
process.env.PORT = process.env.PORT || "3000";
await import("../.next/standalone/server.js");
