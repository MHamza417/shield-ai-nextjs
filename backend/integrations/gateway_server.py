"""Isolated scanner RPC, without Django, application DB, shell or Docker socket."""

import json
import os
import sqlite3
import ssl
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from .registry import connector
from .base import ConnectorError
from .builtin import posture
from shield_domain.signing import verify_signature


class ReplayGuard:
    def __init__(self, path):
        self.path = path
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS nonces(nonce TEXT PRIMARY KEY, seen INTEGER)")

    def accept(self, nonce):
        try:
            with sqlite3.connect(self.path, timeout=3) as db:
                db.execute("DELETE FROM nonces WHERE seen < ?", (int(time.time()) - 120,))
                db.execute("INSERT INTO nonces VALUES (?,?)", (nonce, int(time.time())))
            return True
        except sqlite3.IntegrityError:
            return False


def approved_internal():
    result = []
    for item in os.getenv("SHIELD_INTERNAL_TARGETS", "").split(","):
        if not item.strip():
            continue
        host, port = item.strip().rsplit(":", 1)
        result.append((host, int(port)))
    return result


def dispatch(payload):
    operation = payload.get("operation")
    if operation in {"posture", "create_scan", "start_scan"}:
        auth = payload.get("authorization", {})
        try:
            expires = datetime.fromisoformat(auth.get("expires_at", ""))
        except ValueError:
            raise ConnectorError("Invalid authorization envelope.") from None
        if (
            expires.tzinfo is None
            or expires <= datetime.now(timezone.utc)
            or auth.get("scope") != payload.get("target")
        ):
            raise ConnectorError("Target authorization expired or scope changed.")
    if operation == "posture":
        from .lab_control import budget_request

        budget_request("budget", payload)
        try:
            return posture(payload["target"], approved_internal())
        finally:
            budget_request("stats", payload, release=True)
    if operation == "ping":
        return {"status": "CONNECTED"}
    allowed_ops = {
        "health_check",
        "sync_assets",
        "inventory",
        "fetch_events",
        "clear_events",
        "create_scan",
        "start_scan",
        "get_scan_status",
        "cancel_scan",
        "fetch_findings",
        "fetch_report",
    }
    if operation not in allowed_ops:
        raise ConnectorError("Operation is not allowed.")
    config = payload.get("config", {})
    config["active_target"] = payload.get("target", "")
    origins = [x.strip() for x in os.getenv("INTEGRATION_ALLOWED_ORIGINS", "").split(",") if x.strip()]
    instance = connector(payload["engine"], config, payload.get("secrets", {}), origins)
    if operation == "create_scan":
        from .lab_control import budget_request

        budget_request("budget", payload)
        return {"remote_id": instance.create_scan(payload["target"], payload["profile"], payload["job_id"])}
    if operation in {"health_check", "sync_assets"}:
        return getattr(instance, operation)()
    if operation == "inventory":
        return instance.inventory(payload["agent_id"])
    if operation == "fetch_events":
        return instance.fetch_events(payload["since"], payload.get("until"), payload.get("scroll_id"))
    if operation == "clear_events":
        return instance.clear_events(payload["scroll_id"])
    result = getattr(instance, operation)(payload["remote_id"])
    if operation in {"get_scan_status", "cancel_scan"}:
        from .lab_control import budget_request

        ended = operation == "cancel_scan" or result.get("state") in {"COMPLETED", "FAILED", "CANCELLED"}
        stats = budget_request("stats", payload, release=ended)
        if stats:
            result["coverage_incomplete"] = bool(stats.get("blocked"))
            result["budget"] = stats
    return result


class Handler(BaseHTTPRequestHandler):
    server_version = "ShieldGateway"

    def log_message(self, *args):
        pass  # Request bodies and credentials are never logged.

    def respond(self, status, data):
        raw = json.dumps(data, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.respond(200, {"status": "alive"}) if self.path == "/healthz" else self.respond(
            404, {"error": "Not found"}
        )

    def do_POST(self):
        if self.path != "/rpc":
            return self.respond(404, {"error": "Not found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self.respond(400, {"error": "Invalid body length"})
        if not 0 < length <= 1048576:
            return self.respond(413, {"error": "Request body exceeds limit"})
        self.connection.settimeout(20)
        body = self.rfile.read(length)
        key = os.getenv("GATEWAY_SIGNING_KEY", "")
        if not verify_signature(key, self.headers, body) or not self.server.replay.accept(
            self.headers.get("X-Shield-Nonce", "")
        ):
            return self.respond(403, {"error": "Invalid, expired or replayed authorization"})
        if not self.server.capacity.acquire(blocking=False):
            return self.respond(429, {"error": "Scanner gateway capacity reached"})
        try:
            payload = json.loads(body)
            if not isinstance(payload, dict):
                raise ValueError()
            self.respond(200, {"result": dispatch(payload)})
        except ConnectorError as exc:
            self.respond(422, {"error": str(exc)[:250]})
        except Exception as exc:
            self.respond(502, {"error": "Scanner operation failed: " + type(exc).__name__})
        finally:
            self.server.capacity.release()


def main():
    os.umask(0o077)
    if len(os.getenv("GATEWAY_SIGNING_KEY", "")) < 40:
        raise SystemExit("Configure a strong GATEWAY_SIGNING_KEY.")
    path = Path(os.getenv("GATEWAY_STATE_DIR", str(Path.home() / ".local" / "state" / "dpo-shield-gateway")))
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    server = ThreadingHTTPServer(
        (
            # Isolated container listener; host ports are not published.
            os.getenv("GATEWAY_BIND", "0.0.0.0"),  # nosec B104
            int(os.getenv("GATEWAY_PORT", "8090")),
        ),
        Handler,
    )
    server.replay = ReplayGuard(str(path / "replay.sqlite3"))
    server.capacity = threading.BoundedSemaphore(4)
    if os.getenv("GATEWAY_TLS_CERT"):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(os.environ["GATEWAY_TLS_CERT"], os.environ["GATEWAY_TLS_KEY"])
        server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
