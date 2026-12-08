import { NextRequest, NextResponse } from "next/server";
export const runtime = "nodejs";
export const dynamic = "force-dynamic";
const LIMIT = 11 * 1024 * 1024;
async function proxy(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
) {
  const { path } = await context.params;
  const [prefix, ...parts] = path;
  if (
    !["ui", "v1", "hooks"].includes(prefix) ||
    parts.some((p) => !/^[a-zA-Z0-9_-]+$/.test(p))
  )
    return NextResponse.json({ error: "Invalid route" }, { status: 404 });
  const suffix = parts.join("/");
  const targetPath =
    prefix === "ui"
      ? "/" + suffix + (suffix ? "/" : "")
      : "/" +
        (prefix === "v1" ? "api/v1/" : "hooks/") +
        suffix +
        (suffix ? "/" : "");
  const backendUrl =
    process.env.BACKEND_URL ||
    (process.env.NODE_ENV === "production"
      ? "https://shield-ai-nextjs-2s.onrender.com"
      : "http://127.0.0.1:8000");
  const target = new URL(
    targetPath,
    backendUrl,
  );
  target.search = request.nextUrl.search;
  const headers = new Headers();
  for (const key of [
    "cookie",
    "content-type",
    "x-csrftoken",
    "origin",
    "referer",
    "authorization",
    "user-agent",
  ]) {
    const value = request.headers.get(key);
    if (value) headers.set(key, value);
  }
  headers.set("Host", request.headers.get("host") || "localhost:3000");
  headers.set("Accept", "application/json");
  if (prefix === "ui") headers.set("X-Shield-UI", "1");
  // The public production edge routes directly to Django and overwrites forwarding headers.
  // This local proxy never trusts client-supplied forwarding metadata.
  let body: Uint8Array | undefined;
  if (!["GET", "HEAD"].includes(request.method)) {
    if (Number(request.headers.get("content-length") || 0) > LIMIT)
      return NextResponse.json(
        { error: "Upload exceeds 11 MiB" },
        { status: 413 },
      );
    const reader = request.body?.getReader();
    const chunks: Uint8Array[] = [];
    let length = 0;
    if (reader)
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        length += value.length;
        if (length > LIMIT) {
          await reader.cancel();
          return NextResponse.json(
            { error: "Upload exceeds 11 MiB" },
            { status: 413 },
          );
        }
        chunks.push(value);
      }
    body = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) {
      body.set(chunk, offset);
      offset += chunk.length;
    }
  }
  try {
    const upstream = await fetch(target, {
      method: request.method,
      headers,
      body: body as BodyInit | undefined,
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(90000),
    });
    const out = new Headers({
      "Cache-Control": "no-store, private",
      "X-Content-Type-Options": "nosniff",
    });
    for (const cookie of upstream.headers.getSetCookie())
      out.append("Set-Cookie", cookie);
    for (const key of [
      "content-type",
      "content-disposition",
      "retry-after",
      "x-request-id",
    ]) {
      const value = upstream.headers.get(key);
      if (value) out.set(key, value);
    }
    const location = upstream.headers.get("location");
    if (location && upstream.status >= 300 && upstream.status < 400) {
      const safe =
        location.startsWith("/") &&
        !location.startsWith("//") &&
        !location.includes("\\");
      return NextResponse.json(
        { redirect: safe ? location : "/accounts/login/" },
        { headers: out },
      );
    }
    return new Response(upstream.body, {
      status: upstream.status,
      headers: out,
    });
  } catch {
    return NextResponse.json(
      { error: "The backend is unavailable. Start the backend and retry." },
      { status: 503 },
    );
  }
}
export {
  proxy as GET,
  proxy as POST,
  proxy as PATCH,
  proxy as PUT,
  proxy as DELETE,
  proxy as HEAD,
};
