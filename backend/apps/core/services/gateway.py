import json
import httpx
from django.conf import settings
from django.core.cache import cache
from integrations.base import ConnectorError, RateLimited
from shield_domain.signing import signed_headers


def rpc(payload):
    breaker = "gateway:failures"
    if cache.get(breaker, 0) >= 5:
        raise ConnectorError("Scanner circuit is temporarily open after repeated connection failures.")
    body = json.dumps(payload, separators=(",", ":"), default=str).encode()
    try:
        response = httpx.post(
            settings.GATEWAY_URL.rstrip("/") + "/rpc",
            content=body,
            headers={
                "Content-Type": "application/json",
                **signed_headers(settings.GATEWAY_SIGNING_KEY, body),
            },
            timeout=40,
            follow_redirects=False,
            trust_env=False,  # Internal signed RPC must not traverse ambient HTTP/SOCKS proxies.
        )
        if response.status_code == 429:
            raise RateLimited("Scanner gateway capacity limit reached.")
        if response.status_code != 200:
            raise ConnectorError(
                "Scanner gateway rejected the operation. Review integration health and approved scope."
            )
        cache.delete(breaker)
        return response.json()["result"]
    except httpx.HTTPError:
        if not cache.add(breaker, 1, timeout=60):
            try:
                cache.incr(breaker)
            except ValueError:
                cache.set(breaker, 1, timeout=60)
        raise ConnectorError("Scanner gateway is unavailable or TLS verification failed.") from None
