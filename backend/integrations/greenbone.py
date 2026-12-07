from contextlib import contextmanager
import ipaddress
from urllib.parse import urlsplit
from defusedxml.ElementTree import fromstring
from gvm.connections import TLSConnection, UnixSocketConnection
from gvm.protocols.gmp import Gmp
from .base import BaseSecurityConnector, ConnectorError


def xml_response(value):
    if len(value) > 8 * 1024 * 1024:
        raise ConnectorError("GMP response size limit exceeded.")
    root = fromstring(value)
    if root.get("status", "")[:1] != "2":
        raise ConnectorError("GMP rejected the configured operation.")
    return root


class GreenboneConnector(BaseSecurityConnector):
    capabilities = frozenset({"health", "assets", "create", "status", "cancel", "findings"})

    @contextmanager
    def session(self):
        if self.config.get("socket_path"):
            if self.config["socket_path"] != "/run/gvmd/gvmd.sock":
                raise ConnectorError("GMP socket path is not approved.")
            connection = UnixSocketConnection(path=self.config["socket_path"], timeout=20)
        else:
            if not self.config.get("ca_file"):
                raise ConnectorError("GMP TLS requires an explicitly trusted CA file.")
            p = urlsplit(self.config["endpoint"])
            if f"{p.scheme}://{p.netloc}" not in self.allowed_origins:
                raise ConnectorError("Unapproved GMP origin.")
            connection = TLSConnection(
                hostname=p.hostname, port=p.port or 9390, cafile=self.config["ca_file"], timeout=20
            )
        try:
            with Gmp(connection=connection) as gmp:
                gmp.authenticate(self.secrets.get("username", ""), self.secrets.get("password", ""))
                yield gmp
        except ConnectorError:
            raise
        except Exception as exc:
            raise ConnectorError(
                "Greenbone connection or GMP operation failed: " + type(exc).__name__
            ) from None

    def health_check(self):
        with self.session() as gmp:
            root = xml_response(gmp.get_version())
            return {"status": "CONNECTED", "version": root.findtext("version", "")}

    def sync_assets(self):
        with self.session() as gmp:
            root = xml_response(gmp.get_targets(filter_string="rows=100"))
            return [
                {"id": n.get("id"), "name": n.findtext("name"), "hosts": n.findtext("hosts")}
                for n in root.findall("target")
            ]

    def create_scan(self, target, profile, job_id):
        # Network engines take only operator-approved IP/CIDR scopes; never resolve arbitrary input inside the scanner.
        if target not in self.config.get("approved_targets", []):
            raise ConnectorError("Network target is not operator-approved.")
        try:
            ipaddress.ip_network(target, strict=True)
        except ValueError:
            raise ConnectorError(
                "Greenbone targets must be explicit authorized IP addresses or CIDRs."
            ) from None
        config_id = self.config.get("safe_config_id")
        scanner_id = self.config.get("scanner_id")
        port_list = self.config.get("port_list_id")
        if not all((config_id, scanner_id, port_list)):
            raise ConnectorError("Approve a safe GMP config, port list and scanner first.")
        if not self.config.get("egress_enforced"):
            raise ConnectorError("Target-only scanner egress isolation is required.")
        with self.session() as gmp:
            args = {
                "hosts": [target],
                "port_list_id": port_list,
                "comment": "DPO Shield authorized job " + job_id,
            }
            if profile.get("authentication_allowed"):
                credential_id = self.secrets.get("ssh_credential_id")
                if not credential_id:
                    raise ConnectorError(
                        "Authenticated assessment requires an approved engine credential ID."
                    )
                args["ssh_credential_id"] = credential_id
            tid = xml_response(gmp.create_target("Shield " + job_id, **args)).get("id")
            root = xml_response(
                gmp.create_task(
                    "Shield " + job_id,
                    config_id,
                    tid,
                    scanner_id,
                    preferences={"max_hosts": "1", "max_checks": str(profile["max_concurrency"])},
                )
            )
            return root.get("id")

    def start_scan(self, remote_id):
        with self.session() as gmp:
            xml_response(gmp.start_task(remote_id))
        return {"state": "RUNNING"}

    def get_scan_status(self, remote_id):
        with self.session() as gmp:
            task = xml_response(gmp.get_task(remote_id)).find("task")
            if task is None:
                raise ConnectorError("GMP task not found.")
            state = task.findtext("status", "")
            progress = max(0, int(task.findtext("progress", "0")))
            return {
                "state": {"Done": "COMPLETED", "Stopped": "CANCELLED", "Interrupted": "FAILED"}.get(
                    state, "RUNNING"
                ),
                "progress": progress,
            }

    def cancel_scan(self, remote_id):
        with self.session() as gmp:
            xml_response(gmp.stop_task(remote_id))
        return {"state": "CANCELLED"}

    def fetch_findings(self, remote_id):
        with self.session() as gmp:
            task = xml_response(gmp.get_task(remote_id))
            report = task.find(".//last_report/report")
            if report is None:
                raise ConnectorError("No completed GMP report available.")
            root = xml_response(
                gmp.get_report(
                    report.get("id"), filter_string="rows=5000", details=True, ignore_pagination=False
                )
            )
        return self.normalize_findings(root.findall(".//results/result"))

    def normalize_findings(self, records):
        result = []
        for r in records:
            nvt = r.find("nvt")
            cve = ""
            if nvt is not None:
                cve = next((n.get("id") for n in nvt.findall("refs/ref") if n.get("type") == "cve"), "")
            result.append(
                {
                    "source_id": r.get("id", ""),
                    "title": r.findtext("name", "Network vulnerability"),
                    "description": r.findtext("description", ""),
                    "cvss": r.findtext("severity", "0"),
                    "cve": cve,
                    "issue_key": "gmp:" + (nvt.get("oid", "") if nvt is not None else r.findtext("name", "")),
                    "location": r.findtext("port", ""),
                    "component": r.findtext("host", ""),
                    "evidence": r.findtext("description", ""),
                    "recommendation": nvt.findtext("solution", "")
                    if nvt is not None
                    else "Review the vendor advisory.",
                }
            )
        return result
