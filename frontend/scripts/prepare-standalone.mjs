import { cpSync, existsSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";
const target = resolve(".next/standalone");
if (!existsSync(resolve(target, "server.js")))
  throw new Error("Next.js standalone build is missing");
mkdirSync(resolve(target, ".next"), { recursive: true });
cpSync(resolve(".next/static"), resolve(target, ".next/static"), {
  recursive: true,
});
cpSync(resolve("public"), resolve(target, "public"), { recursive: true });
console.log("Standalone server and static assets are ready.");
