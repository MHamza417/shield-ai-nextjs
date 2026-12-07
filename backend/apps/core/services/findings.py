import hashlib
import re
from datetime import timedelta
from decimal import Decimal
from django.db import transaction
from django.core.exceptions import ValidationError
from django.utils import timezone
from apps.accounts.permissions import require, allows
from apps.core.models import (
    Finding,
    FindingHistory,
    CVERecord,
    RiskAcceptance,
    Notification,
    SecurityScoreSnapshot,
    Asset,
    ScanJob,
)
from apps.core.audit import record
from shield_domain.risk import score_finding, fingerprint, security_score
from shield_domain.workflow import transition


def recalculate(finding):
    a = finding.asset
    result = score_finding(
        cvss=finding.cvss,
        epss=finding.epss,
        kev=finding.kev,
        criticality=a.criticality,
        internet_facing=a.internet_facing,
        production=a.environment == "PRODUCTION",
        age_days=max(0, (timezone.now() - finding.first_seen).days) if finding.first_seen else 0,
        detections=finding.detections,
    )
    finding.risk_score = Decimal(result["score"])
    finding.severity = result["severity"]
    finding.risk_explanation = result


@transaction.atomic
def import_finding(scan, data):
    a = scan.asset
    org = scan.organization
    cve_id = str(data.get("cve", "")).upper()
    cve = None
    if cve_id and re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        cve, _ = CVERecord.objects.get_or_create(cve_id=cve_id)
    fp = fingerprint(
        org.pk,
        a.pk,
        cve=cve_id,
        issue_key=str(data.get("issue_key") or data.get("plugin_id") or data["title"]),
        component=data.get("component", ""),
        location=data.get("location", ""),
    )
    evidence = str(data.get("evidence", ""))[:20000]
    digest = hashlib.sha256(evidence.encode()).hexdigest()
    existing = Finding.objects.select_for_update().filter(organization=org, fingerprint=fp).first()
    fields = {
        "title": str(data["title"])[:250],
        "description": str(data.get("description", ""))[:20000],
        "source": scan.profile.engine,
        "component": str(data.get("component", ""))[:200],
        "location": str(data.get("location", ""))[:500],
        "cve": cve,
        "cwe": str(data.get("cwe", ""))[:50],
        "cvss": Decimal(str(data.get("cvss", 0))),
        "evidence": evidence,
        "evidence_hash": digest,
        "recommendation": str(data.get("recommendation", ""))[:20000],
        "references": data.get("references", [])[:30],
    }
    if not fields["cvss"].is_finite() or not Decimal(0) <= fields["cvss"] <= Decimal(10):
        raise ValidationError("Invalid scanner CVSS.")
    if existing:
        finding = existing
        # Re-importing the same job is idempotent.
        if finding.last_scan_id == scan.pk:
            return finding
        changed = digest != finding.evidence_hash
        if finding.status == "VERIFIED_FIXED" or (finding.status == "FALSE_POSITIVE" and changed):
            FindingHistory.objects.create(
                organization=org,
                finding=finding,
                actor=None,
                old_status=finding.status,
                new_status="REOPENED",
                note="Detected again with subsequent scan evidence.",
            )
            finding.status = "REOPENED"
        finding.detections += 1
        fields.pop("source")
        for k, v in fields.items():
            setattr(finding, k, v)
    else:
        finding = Finding(organization=org, asset=a, fingerprint=fp, **fields)
        finding.sla_deadline = timezone.now() + timedelta(
            days=org.critical_sla_days if fields["cvss"] >= 9 else 30
        )
    finding.source_ids = {**finding.source_ids, scan.profile.engine: str(data.get("source_id", ""))[:180]}
    if cve:
        finding.kev = cve.kev
        finding.epss = cve.epss or 0
        if cve.cvss is not None:
            finding.cvss = max(finding.cvss, cve.cvss)
    finding.last_seen = timezone.now()
    finding.last_scan = scan
    recalculate(finding)
    finding.full_clean()
    finding.save()
    if not existing:
        FindingHistory.objects.create(
            organization=org,
            finding=finding,
            actor=None,
            old_status="",
            new_status="NEW",
            note="Imported from authorized assessment.",
        )
        if finding.severity in {"CRITICAL", "HIGH"} or finding.kev:
            Notification.objects.create(
                organization=org,
                title=finding.title,
                body="Review newly detected risk and supporting evidence.",
                severity=finding.severity,
            )
    return finding


@transaction.atomic
def change_finding(finding, user, new_status, note, verification_scan=None):
    require(user, finding.organization, "finding.write")
    finding = Finding.objects.select_for_update().get(pk=finding.pk)
    verified = False
    if verification_scan:
        # A fresh completed assessment of the same target, engine and profile scope.
        verified = (
            verification_scan.organization_id == finding.organization_id
            and verification_scan.asset_id == finding.asset_id
            and verification_scan.state == "COMPLETED"
            and not verification_scan.summary.get("coverage_incomplete", False)
            and verification_scan.started_at > finding.last_seen
            and finding.source == verification_scan.profile.engine
            and finding.last_scan_id is not None
            and verification_scan.profile_id == finding.last_scan.profile_id
            and verification_scan.authorization.scope == finding.last_scan.authorization.scope
            and not verification_scan.finding_set.filter(pk=finding.pk).exists()
        )
    transition(
        finding.status,
        new_status,
        evidence=note,
        verified_scan=verified,
        approval=allows(user, finding.organization, "finding.approve"),
    )
    if new_status == "RISK_ACCEPTED":
        raise ValidationError("Use the risk acceptance workflow to specify owner, controls, and expiry.")
    old = finding.status
    finding.status = new_status
    finding.save(update_fields=["status", "updated_at"])
    FindingHistory.objects.create(
        organization=finding.organization,
        finding=finding,
        actor=user,
        old_status=old,
        new_status=new_status,
        note=note,
    )
    record(finding.organization, user, "finding.status_changed", finding, {"from": old, "to": new_status})
    return finding


@transaction.atomic
def accept_risk(finding, user, reason, controls, expires_at):
    require(user, finding.organization, "finding.approve")
    finding = Finding.objects.select_for_update().get(pk=finding.pk)
    if not timezone.now() < expires_at <= timezone.now() + timedelta(days=365):
        raise ValidationError("Risk acceptance must expire in at most 365 days.")
    if not controls.strip():
        raise ValidationError("Describe compensating controls or explicitly state none.")
    transition(finding.status, "RISK_ACCEPTED", evidence=reason, approval=True)
    old = finding.status
    finding.status = "RISK_ACCEPTED"
    finding.save(update_fields=["status", "updated_at"])
    item = RiskAcceptance.objects.create(
        organization=finding.organization,
        finding=finding,
        reason=reason,
        controls=controls,
        owner=user,
        approver=user,
        expires_at=expires_at,
    )
    FindingHistory.objects.create(
        organization=finding.organization,
        finding=finding,
        actor=user,
        old_status=old,
        new_status="RISK_ACCEPTED",
        note=reason,
    )
    record(finding.organization, user, "finding.risk_accepted", finding, {"expires": expires_at.isoformat()})
    return item


def snapshot_score(org):
    count = Asset.objects.for_org(org).count()
    assessed = ScanJob.objects.for_org(org).filter(state="COMPLETED").values("asset_id").distinct().count()
    data = security_score(
        list(Finding.objects.for_org(org).filter(is_demo=False).values("risk_score", "status")),
        asset_count=count,
        assessed_assets=assessed,
    )
    return SecurityScoreSnapshot.objects.create(
        organization=org, score=data["score"], coverage=data["coverage"], explanation=data
    )
