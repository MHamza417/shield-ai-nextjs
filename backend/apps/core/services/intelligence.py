import os
from decimal import Decimal
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from apps.core.models import CVERecord, FeedState, Finding
from integrations.intelligence import cisa_catalog, nvd_cve, epss_scores, normalize_nvd
from .findings import recalculate


def sync_kev():
    data = cisa_catalog()
    count = 0
    for item in data.get("vulnerabilities", []):
        obj, _ = CVERecord.objects.get_or_create(cve_id=item["cveID"])
        obj.kev = True
        obj.kev_details = {
            k: item.get(k) for k in ("dateAdded", "dueDate", "requiredAction", "knownRansomwareCampaignUse")
        }
        obj.vendor_product = [item.get("vendorProject", ""), item.get("product", "")]
        obj.save()
        count += 1
    FeedState.objects.update_or_create(
        name="CISA KEV", defaults={"last_success": timezone.now(), "last_error": "", "records": count}
    )
    return count


def sync_epss():
    ids = list(
        CVERecord.objects.filter(finding__isnull=False).distinct().values_list("cve_id", flat=True)[:100]
    )
    rows = epss_scores(ids)
    for item in rows:
        CVERecord.objects.filter(cve_id=item["cve"]).update(
            epss=Decimal(item["epss"]), percentile=Decimal(item["percentile"])
        )
    FeedState.objects.update_or_create(
        name="FIRST EPSS", defaults={"last_success": timezone.now(), "last_error": "", "records": len(rows)}
    )
    return len(rows)


def enrich_one(cve_id):
    raw = nvd_cve(cve_id, os.getenv("NVD_API_KEY", ""))
    if not raw:
        return False
    data = normalize_nvd(raw)
    for field in ("published", "modified"):
        value = parse_datetime(data[field]) if data[field] else None
        if value and timezone.is_naive(value):
            value = timezone.make_aware(value, timezone.get_default_timezone())
        data[field] = value
    data.pop("cve_id")
    data["enriched_at"] = timezone.now()
    CVERecord.objects.update_or_create(cve_id=cve_id, defaults=data)
    FeedState.objects.update_or_create(
        name="NVD", defaults={"last_success": timezone.now(), "last_error": ""}
    )
    return True


def recalculate_enriched():
    for finding in Finding.objects.filter(cve__isnull=False).select_related("cve", "asset")[:10000]:
        finding.kev = finding.cve.kev
        finding.epss = finding.cve.epss or 0
        if finding.cve.cvss is not None:
            finding.cvss = max(finding.cvss, finding.cve.cvss)
        recalculate(finding)
        finding.save(
            update_fields=["kev", "epss", "cvss", "risk_score", "risk_explanation", "severity", "updated_at"]
        )
