from .base import BaseSecurityConnector, ServiceHTTP, ConnectorError, LicenseLimited


class TenableConnector(BaseSecurityConnector):
    capabilities = frozenset({"health", "create", "status", "cancel", "findings"})

    def client(self):
        product = self.config.get("product_type")
        if product not in {"tenable_io", "nessus"}:
            raise LicenseLimited("Configure a supported licensed Tenable VM or Nessus API product.")
        return ServiceHTTP(
            self.config["endpoint"],
            {
                "X-ApiKeys": f"accessKey={self.secrets.get('access_key', '')}; secretKey={self.secrets.get('secret_key', '')}"
            },
            allowed_origins=self.allowed_origins,
        )

    def health_check(self):
        self.client().request("GET", "server/status")
        return {"status": "CONNECTED", "message": "Connectivity confirmed; product API rights still apply."}

    def create_scan(self, target, profile, job_id):
        if target not in self.config.get("approved_targets", []):
            raise ConnectorError("Target is not approved for this licensed connector.")
        if (
            not self.config.get("license_confirmed")
            or not self.config.get("safe_template_uuid")
            or not self.config.get("safe_policy_id")
        ):
            raise LicenseLimited("A licensed API and reviewed safe scan template/policy are required.")
        if not self.config.get("egress_enforced"):
            raise ConnectorError("Target-only scanner egress isolation is required.")
        data = {
            "uuid": self.config["safe_template_uuid"],
            "settings": {
                "name": "Shield " + job_id,
                "text_targets": target,
                "enabled": False,
                "policy_id": int(self.config["safe_policy_id"]),
                "launch": "ON_DEMAND",
            },
        }
        return str(self.client().request("POST", "scans", data=data)["scan"]["id"])

    def scan_path(self, rid):
        if not str(rid).isdigit():
            raise ConnectorError("Invalid scan identifier.")
        return "scans/" + str(rid)

    def start_scan(self, remote_id):
        return self.client().request("POST", self.scan_path(remote_id) + "/launch", data={})

    def get_scan_status(self, remote_id):
        r = self.client().request("GET", self.scan_path(remote_id))
        state = r.get("info", {}).get("status", "")
        return {
            "state": {
                "completed": "COMPLETED",
                "canceled": "CANCELLED",
                "aborted": "FAILED",
                "empty": "FAILED",
            }.get(state, "RUNNING"),
            "progress": 100 if state == "completed" else 0,
        }

    def cancel_scan(self, remote_id):
        self.client().request("POST", self.scan_path(remote_id) + "/stop", data={})
        return {"state": "CANCELLED"}

    def fetch_findings(self, remote_id):
        client = self.client()
        path = self.scan_path(remote_id)
        summary = client.request("GET", path)
        results = []
        if summary.get("info", {}).get("status") != "completed":
            raise ConnectorError("Scan is not complete.")
        for host in summary.get("hosts", [])[:256]:
            hid = int(host["host_id"])
            hostdata = client.request("GET", f"{path}/hosts/{hid}")
            for row in hostdata.get("vulnerabilities", [])[:1000]:
                pid = int(row["plugin_id"])
                detail = client.request("GET", f"{path}/hosts/{hid}/plugins/{pid}")
                attr = detail.get("info", {}).get("plugindescription", {}).get("pluginattributes", {})
                results.append(
                    {
                        "title": row.get("plugin_name", "Tenable finding"),
                        "source_id": str(pid),
                        "issue_key": "tenable:" + str(pid),
                        "cvss": attr.get("risk_information", {}).get(
                            "cvss3_base_score",
                            {0: 0, 1: 2, 2: 5, 3: 8, 4: 9.5}.get(row.get("severity", 0), 0),
                        ),
                        "description": attr.get("description", ""),
                        "recommendation": attr.get("solution", ""),
                        "component": str(host.get("hostname", "")),
                        "location": str(detail.get("outputs", [{}])[0].get("ports", {}))[:500]
                        if detail.get("outputs")
                        else "",
                        "evidence": "\n".join(
                            x.get("plugin_output", "") for x in detail.get("outputs", [])[:20]
                        ),
                    }
                )
        return results
