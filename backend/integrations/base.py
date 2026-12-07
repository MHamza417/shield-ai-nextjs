"""Small connector transport; management destinations are operator-approved."""

import json
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler, HTTPSHandler


class ConnectorError(RuntimeError):
    pass


class NotConfigured(ConnectorError):
    pass


class AuthenticationFailed(ConnectorError):
    pass


class RateLimited(ConnectorError):
    pass


class LicenseLimited(ConnectorError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ServiceHTTP:
    def __init__(self, base_url, headers=None, *, ca_file=None, allowed_origins=()):
        self.base_url = base_url.rstrip("/")
        p = urlsplit(self.base_url)
        origin = f"{p.scheme}://{p.netloc}"
        if p.scheme not in {"http", "https"} or p.username or p.password or p.query or p.fragment:
            raise ConnectorError("Invalid integration endpoint.")
        if origin not in set(allowed_origins):
            raise ConnectorError("Integration origin is not approved by the platform operator.")
        self.headers = headers or {}
        self.opener = build_opener(
            NoRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile=ca_file))
        )

    def request(self, method, path="", *, params=None, data=None, raw=False):
        if "://" in path or path.startswith("//") or ".." in path.split("/"):
            raise ConnectorError("Invalid service path.")
        url = self.base_url + "/" + path.lstrip("/")
        if params:
            url += "?" + urlencode(params)
        body = json.dumps(data).encode() if data is not None else None
        req = Request(
            url,
            data=body,
            method=method,
            headers={
                "User-Agent": "DPO-Shield/1.0",
                "Accept": "application/json",
                **self.headers,
                **({"Content-Type": "application/json"} if body else {}),
            },
        )
        try:
            with self.opener.open(req, timeout=15) as response:
                content = response.read(8 * 1024 * 1024 + 1)
                if len(content) > 8 * 1024 * 1024:
                    raise ConnectorError("Service response exceeded size limit.")
                if raw:
                    return content
                return json.loads(content) if content else {}
        except HTTPError as exc:
            if exc.code in {401, 403}:
                raise AuthenticationFailed("Integration authentication or permission denied.") from None
            if exc.code == 402:
                raise LicenseLimited("Licensed API feature unavailable.") from None
            if exc.code == 429:
                raise RateLimited("Provider rate limit reached; retry later.") from None
            raise ConnectorError(f"Integration returned HTTP {exc.code}.") from None
        except (URLError, TimeoutError, OSError, ValueError):
            raise ConnectorError(
                "Service unavailable, TLS verification failed, or invalid service response."
            ) from None


class BaseSecurityConnector:
    capabilities = frozenset()

    def __init__(self, config, secrets, *, allowed_origins=()):
        self.config = config
        self.secrets = secrets
        self.allowed_origins = allowed_origins
        if not config.get("enabled", True):
            raise NotConfigured("Integration is disabled.")

    def unsupported(self, name):
        raise ConnectorError(f"This provider does not support {name} through this connector.")

    def health_check(self):
        return self.unsupported("health checks")

    def test_credentials(self):
        return self.health_check()

    def sync_assets(self):
        return self.unsupported("asset synchronization")

    def validate_target(self, target):
        from shield_domain.network import parse_url

        parse_url(target)
        allowed = self.config.get("approved_targets", [])
        if target not in allowed:
            raise ConnectorError("Target is outside the connector's operator-approved scope.")
        return target

    def create_scan(self, target, profile, job_id):
        return self.unsupported("scan creation")

    def start_scan(self, remote_id):
        return self.unsupported("scan start")

    def get_scan_status(self, remote_id):
        return self.unsupported("scan status")

    def cancel_scan(self, remote_id):
        return self.unsupported("scan cancellation")

    def fetch_findings(self, remote_id):
        return self.unsupported("finding retrieval")

    def fetch_report(self, remote_id):
        return self.fetch_findings(remote_id)

    def normalize_findings(self, records):
        return records
