"""Public vendor feeds. URL origins are fixed, not user supplied."""

import re
from .base import ServiceHTTP, ConnectorError

CISA_URL = "https://www.cisa.gov"
NVD_URL = "https://services.nvd.nist.gov"
EPSS_URL = "https://api.first.org"


def cisa_catalog():
    return ServiceHTTP(CISA_URL, allowed_origins=[CISA_URL]).request(
        "GET", "sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )


def nvd_cve(cve_id, api_key=""):
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise ConnectorError("Invalid CVE identifier.")
    client = ServiceHTTP(NVD_URL, {"apiKey": api_key} if api_key else {}, allowed_origins=[NVD_URL])
    data = client.request("GET", "rest/json/cves/2.0", params={"cveId": cve_id})
    rows = data.get("vulnerabilities", [])
    return rows[0]["cve"] if rows else None


def epss_scores(cves):
    if len(cves) > 100 or not all(re.fullmatch(r"CVE-\d{4}-\d{4,}", x) for x in cves):
        raise ConnectorError("Invalid bounded CVE batch.")
    if not cves:
        return []
    return (
        ServiceHTTP(EPSS_URL, allowed_origins=[EPSS_URL])
        .request("GET", "data/v1/epss", params={"cve": ",".join(cves)})
        .get("data", [])
    )


def normalize_nvd(cve):
    metrics = cve.get("metrics", {})
    metrics = (
        metrics.get("cvssMetricV40")
        or metrics.get("cvssMetricV31")
        or metrics.get("cvssMetricV30")
        or metrics.get("cvssMetricV2")
        or []
    )
    metric = metrics[0].get("cvssData", {}) if metrics else {}
    return {
        "cve_id": cve["id"],
        "description": next((x["value"] for x in cve.get("descriptions", []) if x["lang"] == "en"), ""),
        "cvss": metric.get("baseScore"),
        "vector": metric.get("vectorString", ""),
        "cwe": ",".join(
            x["value"]
            for w in cve.get("weaknesses", [])
            for x in w.get("description", [])
            if x["lang"] == "en"
        )[:120],
        "published": cve.get("published"),
        "modified": cve.get("lastModified"),
        "references": [x["url"] for x in cve.get("references", [])][:30],
    }
