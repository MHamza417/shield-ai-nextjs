import re
from urllib.parse import urlsplit
from .base import BaseSecurityConnector, ServiceHTTP, ConnectorError


class ZapConnector(BaseSecurityConnector):
    capabilities = frozenset({"health", "create", "status", "cancel", "findings"})

    def client(self):
        if not self.secrets.get("api_key"):
            raise ConnectorError("ZAP API key is required.")
        return ServiceHTTP(
            self.config["endpoint"],
            {"X-ZAP-API-Key": self.secrets["api_key"]},
            allowed_origins=self.allowed_origins,
        )

    def call(self, component, kind, name, params=None):
        response = self.client().request("GET", f"JSON/{component}/{kind}/{name}/", params=params)
        if "code" in response and "message" in response:
            raise ConnectorError("ZAP rejected the configured API operation.")
        return response

    def health_check(self):
        data = self.call("core", "view", "version")
        return {"status": "CONNECTED", "version": data.get("version")}

    def create_scan(self, target, profile, job_id):
        self.validate_target(target)
        if not self.config.get("egress_enforced"):
            raise ConnectorError("ZAP requires operator-confirmed target-only egress isolation.")
        name = "shield-" + job_id
        self.call("core", "action", "newSession", {"name": name, "overwrite": "true"})
        context = self.call("context", "action", "newContext", {"contextName": name})["contextId"]
        p = urlsplit(target)
        scope = re.escape(f"{p.scheme}://{p.netloc}" + (p.path.rstrip("/") or "")) + r"(?:/.*)?(?:\?.*)?"
        self.call("context", "action", "includeInContext", {"contextName": name, "regex": scope})
        self.call("context", "action", "setContextInScope", {"contextName": name, "booleanInScope": "true"})
        self.call("core", "action", "setMode", {"mode": "protected"})
        self.call("spider", "action", "setOptionMaxDepth", {"Integer": 3})
        self.call(
            "spider", "action", "setOptionMaxDuration", {"Integer": max(1, profile["timeout_seconds"] // 60)}
        )
        self.call("spider", "action", "setOptionMaxChildren", {"Integer": min(profile["max_requests"], 50)})
        self.call("spider", "action", "setOptionThreadCount", {"Integer": 1})
        # The isolated egress proxy enforces the global request budget/RPS.
        if profile["intrusiveness"] == "ACTIVE":
            plugins = profile.get("allowed_plugins", [])
            if not plugins:
                raise ConnectorError("Active ZAP profile requires an explicit approved rule list.")
            policy = "Shield-" + job_id
            self.call("ascan", "action", "addScanPolicy", {"scanPolicyName": policy})
            self.call("ascan", "action", "disableAllScanners", {"scanPolicyName": policy})
            self.call(
                "ascan",
                "action",
                "enableScanners",
                {"ids": ",".join(str(int(x)) for x in plugins), "scanPolicyName": policy},
            )
            self.call("ascan", "action", "setOptionThreadPerHost", {"Integer": 1})
            self.call(
                "ascan",
                "action",
                "setOptionMaxScanDurationInMins",
                {"Integer": max(1, profile["timeout_seconds"] // 60)},
            )
            remote = self.call(
                "ascan",
                "action",
                "scan",
                {
                    "url": target,
                    "recurse": "true",
                    "inScopeOnly": "true",
                    "scanPolicyName": policy,
                    "contextId": context,
                },
            )["scan"]
            return "ascan:" + str(remote)
        remote = self.call(
            "spider",
            "action",
            "scan",
            {
                "url": target,
                "maxChildren": min(profile["max_requests"], 50),
                "recurse": "true",
                "contextName": name,
                "subtreeOnly": "true",
            },
        )["scan"]
        return "spider:" + str(remote)

    def start_scan(self, remote_id):
        return {"id": remote_id, "state": "RUNNING"}

    def get_scan_status(self, remote_id):
        component, rid = remote_id.split(":", 1)
        if component not in {"spider", "ascan"} or not rid.isdigit():
            raise ConnectorError("Invalid scoped scan ID.")
        progress = int(self.call(component, "view", "status", {"scanId": rid})["status"])
        queued = int(self.call("pscan", "view", "recordsToScan").get("recordsToScan", 0))
        return {
            "state": "COMPLETED" if progress >= 100 and queued == 0 else "RUNNING",
            "progress": min(progress, 99) if queued else progress,
        }

    def cancel_scan(self, remote_id):
        component, rid = remote_id.split(":", 1)
        if component not in {"spider", "ascan"} or not rid.isdigit():
            raise ConnectorError("Invalid scoped scan ID.")
        self.call(component, "action", "stop", {"scanId": rid})
        return {"state": "CANCELLED"}

    def fetch_findings(self, remote_id):
        target = self.config.get("active_target")
        if not target:
            raise ConnectorError("Assessment target required for result isolation.")
        self.validate_target(target)
        rows = []
        start = 0
        while start < 5000:
            batch = self.call(
                "core", "view", "alerts", {"baseurl": target, "start": start, "count": 250}
            ).get("alerts", [])
            rows.extend(batch)
            if len(batch) < 250:
                break
            start += 250
        return self.normalize_findings(rows)

    def normalize_findings(self, records):
        target = self.config.get("active_target", "")
        allowed = urlsplit(target)
        results = []
        for x in records:
            p = urlsplit(x.get("url", ""))
            if (p.scheme, p.netloc) != (allowed.scheme, allowed.netloc):
                continue
            if allowed.path.rstrip("/") and not (
                p.path == allowed.path or p.path.startswith(allowed.path.rstrip("/") + "/")
            ):
                continue
            results.append(
                {
                    "title": x.get("alert", "ZAP finding"),
                    "description": x.get("description", ""),
                    "cvss": {"0": "0", "1": "2", "2": "5", "3": "8"}.get(str(x.get("riskcode", 0)), "0"),
                    "cwe": "CWE-" + str(x.get("cweid", "")),
                    "issue_key": "zap:" + str(x.get("pluginId", "")),
                    "source_id": str(x.get("id", "")),
                    "location": p.path,
                    "evidence": x.get("evidence", ""),
                    "recommendation": x.get("solution", ""),
                }
            )
        return results
