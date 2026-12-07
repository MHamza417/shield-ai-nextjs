import hashlib
import uuid
import dns.resolver
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.core.exceptions import ValidationError
from apps.core.models import UptimeCheck, CertificateMonitor, Notification, EmailDomainPosture, ScanProfile
from apps.core.services.scans import assert_authorized, profile_data
from apps.core.services.gateway import rpc


def check_monitor(monitor):
    asset = monitor.asset
    auth = asset.authorizations.filter(revoked_at__isnull=True, expires_at__gt=timezone.now()).first()
    profile = ScanProfile.objects.get(slug="passive")
    assert_authorized(asset, profile, auth)
    result = rpc(
        {
            "operation": "posture",
            "job_id": str(uuid.uuid4()),
            "target": auth.scope,
            "authorization": {"scope": auth.scope, "expires_at": auth.expires_at.isoformat()},
            "profile": profile_data(profile),
        }
    )
    summary = result["summary"]
    status = summary["http_status"]
    available = status == monitor.expected_status and (
        not monitor.expected_hash or summary["content_sha256"] == monitor.expected_hash
    )
    UptimeCheck.objects.create(
        organization=asset.organization,
        monitor=monitor,
        available=available,
        response_ms=summary["response_ms"],
        status_code=status,
        content_sha256=summary["content_sha256"],
        details={"addresses": summary["addresses"]},
    )
    if monitor.last_up is not None and available != monitor.last_up:
        Notification.objects.create(
            organization=asset.organization,
            title=("Service recovered: " if available else "Uptime outage: ") + asset.name,
            severity="INFO" if available else "HIGH",
        )
    monitor.last_up = available
    monitor.last_checked = timezone.now()
    monitor.save()
    cert = summary.get("certificate")
    if cert:
        fingerprint = hashlib.sha256(str(cert).encode()).hexdigest()
        prior = CertificateMonitor.objects.filter(asset=asset).first()
        expires = parse_datetime(summary["expires_at"]) if summary.get("expires_at") else None
        CertificateMonitor.objects.update_or_create(
            organization=asset.organization,
            asset=asset,
            defaults={
                "valid": True,
                "expires_at": expires,
                "fingerprint": fingerprint,
                "issuer": str(cert.get("issuer", ""))[:250],
                "details": cert,
            },
        )
        if prior and prior.fingerprint != fingerprint:
            Notification.objects.create(
                organization=asset.organization, title="Certificate changed: " + asset.name
            )
        if expires:
            days = (expires - timezone.now()).days
            threshold = next((d for d in (1, 3, 7, 14, 30) if days <= d), None)
            if threshold:
                key = f"cert:{asset.pk}:{fingerprint}:{threshold}"
                Notification.objects.get_or_create(
                    organization=asset.organization,
                    dedupe_key=key,
                    defaults={
                        "title": f"Certificate expires within {threshold} days: {asset.name}",
                        "severity": "HIGH" if threshold <= 7 else "WARNING",
                    },
                )
    return summary


def domain_posture(asset, selector=""):
    if asset.state not in {"VERIFIED", "SCAN_AUTHORIZED"}:
        raise ValidationError("Verify the email domain first.")
    if selector and not all(c.isalnum() or c in "_-" for c in selector):
        raise ValidationError("Invalid DKIM selector.")

    def txt(name, kind="TXT"):
        try:
            rows = dns.resolver.resolve(name, kind, lifetime=5)
            return [
                b"".join(r.strings).decode(errors="replace") if kind == "TXT" else r.to_text() for r in rows
            ][:30]
        except dns.resolver.DNSException:
            return []

    values = txt(asset.hostname)
    data = {
        "spf": [x for x in values if x.lower().startswith("v=spf1")],
        "dmarc": txt("_dmarc." + asset.hostname),
        "mx": txt(asset.hostname, "MX"),
        "dkim_selector": selector,
        "dkim": txt(selector + "._domainkey." + asset.hostname) if selector else [],
        "notes": [
            "DKIM is checked only for the supplied selector; there is no exhaustive selector discovery.",
            "DNS records alone do not prove message authentication or DMARC alignment.",
        ],
    }
    obj, _ = EmailDomainPosture.objects.update_or_create(
        organization=asset.organization, asset=asset, defaults=data
    )
    return obj
