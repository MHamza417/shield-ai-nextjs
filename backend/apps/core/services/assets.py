import ipaddress
import re
from datetime import timedelta
from urllib.parse import urlsplit
import dns.resolver
from django.db import transaction
from django.core.exceptions import PermissionDenied, ValidationError
from django.utils import timezone
from apps.accounts.permissions import require
from apps.core.models import Asset, AssetVerification, AssetAuthorization, ScanProfile, Endpoint
from apps.core.audit import record
from shield_domain.network import parse_url, fetch, NetworkDenied


def validate_asset_data(data):
    value = dict(data)
    if value.get("url"):
        _, host, _ = parse_url(value["url"])
        if value.get("hostname") and value["hostname"].lower().rstrip(".") != host:
            raise ValidationError("URL and hostname must describe the same asset.")
        value["hostname"] = host
    host = value.get("hostname", "")
    if host:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if (
                len(host) > 253
                or not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?", host)
                or ".." in host
            ):
                raise ValidationError("Use an ASCII hostname (IDNA/punycode where necessary).") from None
    if value.get("network_range"):
        ipaddress.ip_network(value["network_range"], strict=True)
    if not any(value.get(k) for k in ("hostname", "url", "ip", "network_range")):
        raise ValidationError("An asset needs a hostname, URL, IP, or network range.")
    return value


@transaction.atomic
def create_asset(org, user, data):
    require(user, org, "asset.write")
    limits = {"STARTER": 25, "PROFESSIONAL": 250, "ENTERPRISE": 10000}
    type(org).objects.select_for_update().get(pk=org.pk)
    if Asset.objects.for_org(org).count() >= limits[org.plan]:
        raise ValidationError("Asset plan limit reached.")
    data = validate_asset_data(data)
    allowed = {
        "name",
        "asset_type",
        "hostname",
        "url",
        "ip",
        "network_range",
        "environment",
        "criticality",
        "internet_facing",
        "business_owner",
        "technical_owner",
        "tags",
        "notes",
    }
    asset = Asset(organization=org, **{k: v for k, v in data.items() if k in allowed})
    asset.full_clean()
    asset.save()
    record(org, user, "asset.created", asset)
    return asset


@transaction.atomic
def verify_asset(asset, user, method, evidence=""):
    require(user, asset.organization, "asset.write")
    asset = Asset.objects.select_for_update().get(pk=asset.pk)
    if asset.state in {"REVOKED", "SUSPENDED"}:
        raise ValidationError("A revoked/suspended asset requires platform review.")
    token = "dpo-shield-verification=" + asset.verification_token
    successful = False
    if method == "DNS":
        if not asset.hostname:
            raise ValidationError("DNS verification requires a hostname.")
        try:
            answers = dns.resolver.resolve("_dpo-shield." + asset.hostname, "TXT", lifetime=5)
            successful = any(b"".join(x.strings).decode("utf-8", errors="replace") == token for x in answers)
        except (dns.resolver.DNSException, UnicodeError):
            successful = False
        evidence = "DNS TXT token matched" if successful else "DNS TXT token not found"
    elif method == "HTTP":
        if not asset.url:
            raise ValidationError("HTTP verification requires a URL.")
        p = urlsplit(asset.url)
        url = f"{p.scheme}://{p.netloc}/.well-known/dpo-shield-verification.txt"
        try:
            result = fetch(url, limit=4096)
            successful = result["status"] == 200 and result["body"].decode().strip() == token
        except (NetworkDenied, OSError, UnicodeError):
            successful = False
        evidence = "Pinned HTTP token matched" if successful else "HTTP token could not be verified"
    elif method == "AGENT":
        successful = (
            Endpoint.objects.for_org(asset.organization)
            .filter(asset=asset, status="ONLINE", integration__approved=True, integration__enabled=True)
            .exists()
        )
        evidence = (
            "Verified enrolled agent mapping" if successful else "No healthy platform-approved agent mapping"
        )
    elif method in {"MANUAL", "CLOUD"}:
        if not user.is_superuser:
            raise PermissionDenied("Platform admin approval is required.")
        if len(evidence.strip()) < 20:
            raise ValidationError("Document the authorization evidence and approved account/scope.")
        successful = True
    else:
        raise ValidationError("Unsupported verification method.")
    verification = AssetVerification.objects.create(
        organization=asset.organization,
        asset=asset,
        method=method,
        successful=successful,
        evidence=evidence,
        verified_by=user,
    )
    if successful:
        asset.state = "VERIFIED"
        asset.save(update_fields=["state", "updated_at"])
    record(
        asset.organization, user, "asset.verification", asset, {"method": method, "successful": successful}
    )
    return verification


@transaction.atomic
def authorize_asset(asset, user, profiles, evidence, days=30, enhanced=False):
    require(user, asset.organization, "asset.authorize")
    asset = Asset.objects.select_for_update().get(pk=asset.pk)
    if asset.state not in {"VERIFIED", "SCAN_AUTHORIZED"}:
        raise ValidationError("Verify asset ownership first.")
    if len(evidence.strip()) < 15:
        raise ValidationError("Document consent and the purpose of this assessment.")
    if not 1 <= int(days) <= 90:
        raise ValidationError("Authorization must expire within 1–90 days.")
    names = list(ScanProfile.objects.filter(slug__in=profiles, enabled=True).values_list("slug", flat=True))
    if not names or set(names) != set(profiles):
        raise ValidationError("Choose valid enabled scan profiles.")
    if (asset.asset_type == "NETWORK_RANGE" or enhanced) and not user.is_superuser:
        raise PermissionDenied("Enhanced network scope requires platform administrator approval.")
    now = timezone.now()
    asset.authorizations.filter(revoked_at__isnull=True).update(revoked_at=now)
    auth = AssetAuthorization.objects.create(
        organization=asset.organization,
        asset=asset,
        approved_by=user,
        evidence=evidence,
        scope=asset.url or asset.network_range or asset.ip or asset.hostname,
        approved_profiles=names,
        enhanced=enhanced,
        expires_at=now + timedelta(days=int(days)),
    )
    asset.state = "SCAN_AUTHORIZED"
    asset.save(update_fields=["state", "updated_at"])
    record(
        asset.organization,
        user,
        "asset.authorized",
        asset,
        {"profiles": names, "expires_at": auth.expires_at.isoformat(), "enhanced": enhanced},
    )
    return auth


@transaction.atomic
def revoke_asset(asset, user):
    require(user, asset.organization, "asset.authorize")
    asset = Asset.objects.select_for_update().get(pk=asset.pk)
    asset.authorizations.filter(revoked_at__isnull=True).update(revoked_at=timezone.now())
    asset.state = "REVOKED"
    asset.save(update_fields=["state", "updated_at"])
    asset.scans.filter(state__in=["QUEUED", "RUNNING"]).update(cancel_requested=True)
    record(asset.organization, user, "asset.revoked", asset)
