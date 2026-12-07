from datetime import datetime, timezone
from .base import BaseSecurityConnector, ServiceHTTP, ConnectorError, LicenseLimited


class BurpDastConnector(BaseSecurityConnector):
    capabilities = frozenset({"health", "assets", "create", "status", "cancel", "findings", "report"})

    def query(self, query, variables=None):
        client = ServiceHTTP(
            self.config["endpoint"],
            {"Authorization": self.secrets.get("api_key", "")},
            allowed_origins=self.allowed_origins,
        )
        result = client.request("POST", "graphql/v1", data={"query": query, "variables": variables or {}})
        if result.get("errors"):
            raise ConnectorError(
                "Burp GraphQL rejected the request; check schema version, API permissions and licence."
            )
        return result.get("data", {})

    def health_check(self):
        self.query("query { site_tree { sites { id name } } }")
        return {"status": "CONNECTED"}

    def sync_assets(self):
        return self.query("query { site_tree { sites { id name } } }").get("site_tree", {}).get("sites", [])

    def create_scan(self, target, profile, job_id):
        self.validate_target(target)
        sid = self.config.get("site_map", {}).get(target)
        policy = self.config.get("safe_scan_configuration_ids")
        if not sid or not policy or not self.config.get("license_confirmed"):
            raise LicenseLimited(
                "Map an authorized site and reviewed scan configuration in a licensed DAST instance."
            )
        if not self.config.get("egress_enforced"):
            raise ConnectorError("Target-only DAST egress isolation is required.")
        # Site scope is confirmed from the engine immediately before scheduling.
        site = self.query(
            "query($id: ID!){site(id:$id){id scope {included_urls excluded_urls}}}", {"id": sid}
        )["site"]
        if set(site["scope"]["included_urls"]) != {target}:
            raise ConnectorError("Burp site scope differs from the single approved target.")
        data = {
            "site_ids": [sid],
            "schedule": {
                "initial_run_time": datetime.now(timezone.utc).isoformat(),
                "name": "Shield " + job_id,
            },
            "scan_configuration_ids": policy,
            "verbose_debug": False,
        }
        result = self.query(
            "mutation($input: CreateScheduleItemInput!){create_schedule_item(input:$input){schedule_item{id}}}",
            {"input": data},
        )
        return "schedule:" + result["create_schedule_item"]["schedule_item"]["id"]

    def start_scan(self, remote_id):
        return {"state": "RUNNING", "id": remote_id}

    def scan(self, remote_id):
        if not remote_id.startswith("schedule:"):
            raise ConnectorError("Invalid owned Burp schedule reference.")
        data = self.query(
            "query($id: ID!){scans(schedule_item_id:$id,limit:1){id status progress_percentage}}",
            {"id": remote_id.split(":", 1)[1]},
        )
        return next(iter(data.get("scans", [])), None)

    def get_scan_status(self, remote_id):
        data = self.scan(remote_id)
        if not data:
            return {"state": "RUNNING", "progress": 0}
        return {
            "state": {"succeeded": "COMPLETED", "failed": "FAILED", "cancelled": "CANCELLED"}.get(
                data["status"], "RUNNING"
            ),
            "progress": data.get("progress_percentage") or 0,
        }

    def cancel_scan(self, remote_id):
        item = self.scan(remote_id)
        if item:
            self.query(
                "mutation($input:CancelScanInput!){cancel_scan(input:$input){id}}",
                {"input": {"id": item["id"]}},
            )
        else:
            self.query(
                "mutation($input:DeleteScheduleItemInput!){delete_schedule_item(input:$input){id}}",
                {"input": {"id": remote_id.split(":", 1)[1]}},
            )
        return {"state": "CANCELLED"}

    def fetch_findings(self, remote_id):
        scan = self.scan(remote_id)
        if not scan or scan["status"] != "succeeded":
            raise ConnectorError("Burp scan has not completed.")
        rows = []
        for offset in range(0, 5000, 100):
            data = self.query(
                "query($id:ID!,$start:Int!){scan(id:$id){issues(start:$start,count:100){serial_number severity path issue_type {type_index name description_html remediation_html}}}}",
                {"id": scan["id"], "start": offset},
            )
            batch = data["scan"].get("issues", [])
            rows.extend(batch)
            if len(batch) < 100:
                break
        return self.normalize_findings(rows)

    def normalize_findings(self, records):
        return [
            {
                "title": x["issue_type"]["name"],
                "issue_key": "burp:" + str(x["issue_type"]["type_index"]),
                "source_id": str(x["serial_number"]),
                "cvss": {"high": "8", "medium": "5", "low": "2", "info": "0"}.get(x["severity"].lower(), "0"),
                "location": x.get("path", ""),
                "description": x["issue_type"].get("description_html", ""),
                "recommendation": x["issue_type"].get("remediation_html", ""),
            }
            for x in records
        ]

    def fetch_report(self, remote_id):
        scan = self.scan(remote_id)
        if not scan:
            raise ConnectorError("Burp report is unavailable.")
        return self.query("query($id:ID!){burp_xml_report(scan_id:$id){report_xml}}", {"id": scan["id"]})
