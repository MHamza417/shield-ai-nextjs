"""Target-specific, budgeted reverse proxy for the isolated permissioned lab.

No CONNECT, dynamic upstream selection, filesystem access or shell execution.
Budget control is HMAC authenticated; request counters survive gateway retries by job ID.
This HTTP-only lab component is not a production forward proxy.
"""

import http.client
import json
import os
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, unquote
from shield_domain.signing import verify_signature

HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


class Budget:
    def __init__(self):
        self.lock = threading.Lock()
        self.current = {}
        self.used_nonces = set()

    def configure(self, data):
        target = urlsplit(data["target"])
        port = target.port or 80
        if (
            target.scheme != "http"
            or target.hostname != "lab-proxy"
            or port not in {3000, 8080}
            or target.username
            or target.query
            or target.fragment
        ):
            raise ValueError("Only exact local lab proxy targets are supported.")
        expires = datetime.fromisoformat(data["expires_at"]).timestamp()
        if not time.time() < expires <= time.time() + 3700:
            raise ValueError("Invalid proxy deadline.")
        budget = int(data["max_requests"])
        rps = int(data["max_rps"])
        if not 1 <= budget <= 500 or not 1 <= rps <= 5:
            raise ValueError("Invalid lab request budget.")
        with self.lock:
            current = self.current.get(port)
            if current and current["job_id"] == data["job_id"]:
                return
            if current and current["expires"] > time.time():
                raise ValueError("A lab assessment already holds this target.")
            self.current[port] = {
                "job_id": data["job_id"],
                "expires": expires,
                "limit": budget,
                "rps": rps,
                "requests": 0,
                "blocked": 0,
                "last": 0,
                "path": target.path.rstrip("/") or "/",
                "active": bool(data.get("active")),
            }

    def authorize(self, port, path, method):
        with self.lock:
            current = self.current.get(port)
            if not current or current["expires"] <= time.time():
                return False
            prefix = current["path"]
            parsed = urlsplit(path)
            decoded = unquote(parsed.path)
            if "\\" in decoded or ".." in decoded.split("/"):
                current["blocked"] += 1
                return False
            # Absolute proxy URLs and off-path requests never reach upstream.
            if (
                parsed.scheme
                or parsed.netloc
                or (prefix != "/" and parsed.path != prefix and not parsed.path.startswith(prefix + "/"))
            ):
                current["blocked"] += 1
                return False
            if method not in ({"GET", "HEAD", "POST", "OPTIONS"} if current["active"] else {"GET", "HEAD"}):
                current["blocked"] += 1
                return False
            if (
                current["requests"] >= current["limit"]
                or time.monotonic() - current["last"] < 1 / current["rps"]
            ):
                current["blocked"] += 1
                return False
            current["last"] = time.monotonic()
            current["requests"] += 1
            return True

    def stats(self, job_id, release=False):
        with self.lock:
            for current in self.current.values():
                if current["job_id"] == job_id:
                    result = {k: current[k] for k in ("requests", "blocked", "limit")}
                    if release:
                        current["expires"] = 0
                    return result
        return {}


BUDGET = Budget()
TARGET_LOCKS = {port: threading.Lock() for port in (3000, 8080)}


class LabHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def fail(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def control(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 4096:
                return self.fail(413)
            body = self.rfile.read(size)
            nonce = self.headers.get("X-Shield-Nonce", "")
            if not verify_signature(os.getenv("LAB_PROXY_KEY", ""), self.headers, body):
                return self.fail(403)
            with BUDGET.lock:
                if nonce in BUDGET.used_nonces:
                    return self.fail(403)
                # At most a few control calls per assessment. Bound the replay set.
                if len(BUDGET.used_nonces) > 10000:
                    return self.fail(503)
                BUDGET.used_nonces.add(nonce)
            data = json.loads(body)
            if self.path == "/budget":
                BUDGET.configure(data)
                result = {"accepted": True}
            elif self.path == "/stats":
                result = BUDGET.stats(data["job_id"], bool(data.get("release")))
            else:
                return self.fail(404)
            raw = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except (ValueError, KeyError, TypeError):
            self.fail(400)

    def forward(self):
        self.connection.settimeout(15)
        if self.server.server_port == 8091:
            return self.control() if self.command == "POST" else self.fail(405)
        lock = TARGET_LOCKS[self.server.server_port]
        if not lock.acquire(blocking=False):
            with BUDGET.lock:
                current = BUDGET.current.get(self.server.server_port)
                if current:
                    current["blocked"] += 1
            return self.fail(429)
        try:
            return self.forward_target()
        finally:
            lock.release()

    def forward_target(self):
        if not BUDGET.authorize(self.server.server_port, self.path, self.command):
            return self.fail(429)
        upstream = {3000: ("juice-shop", 3000), 8080: ("webgoat", 8080)}[self.server.server_port]
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 <= size <= 1048576 or self.headers.get("Transfer-Encoding"):
                return self.fail(413)
            body = self.rfile.read(size) if size else None
            headers = {
                k: v for k, v in self.headers.items() if k.lower() not in HOP | {"host", "content-length"}
            }
            headers["Host"] = f"lab-proxy:{self.server.server_port}"
            headers["Connection"] = "close"
            conn = http.client.HTTPConnection(*upstream, timeout=10)
            try:
                conn.request(self.command, self.path, body=body, headers=headers)
                response = conn.getresponse()
                raw = response.read(4 * 1024 * 1024 + 1)
                if len(raw) > 4 * 1024 * 1024:
                    return self.fail(502)
                self.send_response(response.status)
                for key, value in response.getheaders():
                    if key.lower() not in HOP | {"content-length"}:
                        self.send_header(key, value)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(raw)
            finally:
                conn.close()
        except (OSError, ValueError, http.client.HTTPException):
            self.fail(502)

    do_GET = forward
    do_HEAD = forward
    do_POST = forward
    do_OPTIONS = forward

    def do_CONNECT(self):
        self.fail(405)

    def do_DELETE(self):
        self.fail(405)

    def do_PUT(self):
        self.fail(405)


def main():
    if len(os.getenv("LAB_PROXY_KEY", "")) < 40:
        raise SystemExit("Configure a strong LAB_PROXY_KEY.")
    # Isolated lab networks only; no published ports.
    servers = [ThreadingHTTPServer(("0.0.0.0", port), LabHandler) for port in (3000, 8080, 8091)]  # nosec B104
    for server in servers[:-1]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    servers[-1].serve_forever()


if __name__ == "__main__":
    main()
