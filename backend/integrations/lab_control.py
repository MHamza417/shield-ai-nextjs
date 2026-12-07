import json
import os
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from shield_domain.signing import signed_headers
from .base import ServiceHTTP, ConnectorError


def budget_request(operation, payload, *, release=False):
    target = urlsplit(payload.get("target", ""))
    if target.hostname != "lab-proxy":
        return {}
    key = os.getenv("LAB_PROXY_KEY", "")
    if len(key) < 40:
        raise ConnectorError("The isolated lab proxy signing key is not configured.")
    url = "http://lab-proxy:8091"
    job_id = payload.get("job_id", "")
    if not job_id:
        raise ConnectorError("Lab assessment job ID is required.")
    if operation == "budget":
        profile = payload["profile"]
        expires = min(
            datetime.fromisoformat(payload["authorization"]["expires_at"]),
            datetime.now(timezone.utc) + timedelta(seconds=profile["timeout_seconds"]),
        )
        data = {
            "job_id": job_id,
            "target": payload["target"],
            "expires_at": expires.isoformat(),
            "max_requests": profile["max_requests"],
            "max_rps": profile["max_rps"],
            "active": profile["intrusiveness"] == "ACTIVE",
        }
    else:
        data = {"job_id": job_id, "release": release}
    body = json.dumps(data).encode()
    return ServiceHTTP(url, signed_headers(key, body), allowed_origins=[url]).request(
        "POST", operation, data=data
    )
