import hashlib
import logging
import time
from datetime import timedelta
from urllib.parse import urlsplit
from django.conf import settings
from django.utils import timezone
from django.core.exceptions import ValidationError, PermissionDenied
from apps.accounts.permissions import require
from apps.core.models import Integration, Endpoint, SecurityEventReference
from apps.core.crypto import encrypt, decrypt
from apps.core.audit import record
from .gateway import rpc
from integrations.base import ConnectorError
from django.utils.dateparse import parse_datetime

logger = logging.getLogger("shield.integrations")


def save_integration(org, user, kind, name, endpoint, secrets, config, enabled=False):
    require(user, org, "integration.manage")
    if kind not in {"WAZUH", "GREENBONE", "ZAP", "TENABLE", "BURP"}:
        raise ValidationError(
            "This integration is not implemented in this release. ClamAV is configured by the platform operator."
        )
    if not isinstance(name, str) or not 1 <= len(name) <= 140:
        raise ValidationError("A name of at most 140 characters is required.")
    endpoint = endpoint.rstrip("/")
    p = urlsplit(endpoint)
    if p.scheme not in {"https", "http"} or p.username or p.password or p.query or p.fragment:
        raise ValidationError("Use a plain HTTP(S) management endpoint without credentials.")
    # Customer can request configuration, but cannot approve new network reachability.
    current = Integration.objects.for_org(org).filter(kind=kind).first()
    if not isinstance(config, dict) or not isinstance(secrets, dict):
        raise ValidationError("Configuration and credentials must be JSON objects.")

    def contains_secret(value):
        if isinstance(value, dict):
            return any(
                str(k).lower()
                in {
                    "password",
                    "secret",
                    "api_key",
                    "access_key",
                    "secret_key",
                    "token",
                    "private_key",
                    "authorization",
                }
                or contains_secret(v)
                for k, v in value.items()
            )
        return any(contains_secret(v) for v in value) if isinstance(value, list) else False

    if contains_secret(config):
        raise ValidationError("Put secrets in the encrypted credentials field, not configuration.")
    if len(str(config)) > 20000 or len(str(secrets)) > 20000:
        raise ValidationError("Integration configuration exceeds size limit.")
    if current and not secrets:
        ciphertext = current.ciphertext
    else:
        ciphertext = encrypt(secrets)
    integration, _ = Integration.objects.update_or_create(
        organization=org,
        kind=kind,
        defaults={
            "name": name,
            "endpoint": endpoint,
            "config": config,
            "ciphertext": ciphertext,
            "enabled": enabled,
            "approved": False,
            "health": "PENDING_APPROVAL" if enabled else "NOT_CONFIGURED",
        },
    )
    record(org, user, "integration.configuration_changed", integration, {"kind": kind, "enabled": enabled})
    return integration


def approve_integration(integration, user):
    if not user.is_superuser:
        raise PermissionDenied("Platform admin must approve service destinations and scan scope.")
    p = urlsplit(integration.endpoint)
    if f"{p.scheme}://{p.netloc}" not in settings.INTEGRATION_ALLOWED_ORIGINS:
        raise ValidationError(
            "Add this exact origin to the operator INTEGRATION_ALLOWED_ORIGINS before approval."
        )
    # One dedicated engine instance per tenant; shared Wazuh needs a scoped group/user.
    if (
        integration.kind in {"ZAP", "GREENBONE", "TENABLE", "BURP"}
        and Integration.objects.filter(endpoint=integration.endpoint, approved=True)
        .exclude(pk=integration.pk)
        .exists()
    ):
        raise ValidationError(
            "This engine endpoint is already assigned; configure a dedicated tenant engine."
        )
    if integration.kind == "WAZUH" and not integration.config.get("group"):
        raise ValidationError("A tenant-specific Wazuh group is mandatory.")
    integration.approved = True
    integration.save(update_fields=["approved", "updated_at"])
    record(integration.organization, user, "integration.approved", integration)


def engine_request(integration, operation, **extra):
    if not integration.enabled or not integration.approved:
        raise ValidationError("Integration is not enabled and platform-approved.")
    return rpc(
        {
            "operation": operation,
            "engine": integration.kind,
            "config": {**integration.config, "endpoint": integration.endpoint},
            "secrets": decrypt(integration.ciphertext),
            **extra,
        }
    )


def health(integration, user):
    require(user, integration.organization, "integration.manage")
    try:
        result = engine_request(integration, "health_check")
        integration.health = result.get("status", "CONNECTED")
        integration.last_error = ""
    except Exception as exc:
        integration.health = "FAILED"
        integration.last_error = "Connection test failed: " + type(exc).__name__
        result = {"status": "FAILED", "message": integration.last_error}
    integration.last_checked = timezone.now()
    integration.save(update_fields=["health", "last_checked", "last_error", "updated_at"])
    record(
        integration.organization,
        user,
        "integration.health_tested",
        integration,
        {"status": integration.health},
    )
    return result


def sync_wazuh(integration):
    rows = engine_request(integration, "sync_assets")
    ids = []
    for row in rows:
        remote_id = str(row["id"])
        ids.append(remote_id)
        ip = row.get("ip")
        import ipaddress

        try:
            ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            ip = None
        heartbeat = parse_datetime(row.get("lastKeepAlive", ""))
        if heartbeat and timezone.is_naive(heartbeat):
            heartbeat = timezone.make_aware(heartbeat)
        Endpoint.objects.update_or_create(
            organization=integration.organization,
            integration=integration,
            remote_id=remote_id,
            defaults={
                "name": row.get("name", remote_id),
                "status": {
                    "active": "ONLINE",
                    "disconnected": "OFFLINE",
                    "never_connected": "NEVER_CONNECTED",
                    "pending": "NEVER_CONNECTED",
                }.get(row.get("status"), "OFFLINE"),
                "ip": ip,
                "os": str(row.get("os", {}).get("name", ""))[:180],
                "agent_version": row.get("version", "")[:80],
                "last_heartbeat": heartbeat,
            },
        )
    integration.endpoints.exclude(remote_id__in=ids).update(status="OFFLINE")
    return len(rows)


def import_wazuh_events(integration, rows):
    endpoints = dict(integration.endpoints.values_list("remote_id", "asset_id"))
    pending = []
    legacy_ids = {}
    for row in rows:
        data = row.get("_source", {})
        aid = str(data.get("agent", {}).get("id", ""))
        if aid not in endpoints:
            continue
        remote_id, index = str(row.get("_id", "")), str(row.get("_index", ""))
        if not remote_id or not index:
            raise ValidationError("Wazuh event identity is missing.")
        # Index names are part of identity: different daily indices can reuse _id.
        event_id = hashlib.sha256(f"{integration.pk}\0{index}\0{remote_id}".encode()).hexdigest()
        reference = (index + "/" + remote_id)[:300]
        legacy_ids[event_id] = (remote_id[:160], reference)
        rule = data.get("rule", {})
        level = int(rule.get("level", 0))
        timestamp = parse_datetime(data.get("timestamp", ""))
        if timestamp is None:
            raise ValidationError("Wazuh event timestamp is invalid.")
        if timezone.is_naive(timestamp):
            timestamp = timezone.make_aware(timestamp)
        pending.append(
            SecurityEventReference(
                organization=integration.organization,
                source="WAZUH",
                source_event_id=event_id,
                **{
                    "asset_id": endpoints[aid],
                    "timestamp": timestamp,
                    "category": str(data.get("decoder", {}).get("name", "security"))[:80],
                    "severity": "CRITICAL"
                    if level >= 13
                    else "HIGH"
                    if level >= 10
                    else "MEDIUM"
                    if level >= 7
                    else "LOW",
                    "rule": str(rule.get("id", ""))[:100],
                    "title": str(rule.get("description", "Security event"))[:250],
                    "mitre": rule.get("mitre", {}).get("id", []),
                    "raw_reference": reference,
                },
            )
        )
    if not pending:
        return 0
    existing = dict(
        SecurityEventReference.objects.filter(
            organization=integration.organization,
            source="WAZUH",
            source_event_id__in=list(legacy_ids) + [value[0] for value in legacy_ids.values()],
        ).values_list("source_event_id", "raw_reference")
    )
    unique = {}
    for event in pending:
        old_id, reference = legacy_ids[event.source_event_id]
        if event.source_event_id not in existing and existing.get(old_id) != reference:
            unique[event.source_event_id] = event
    # A shared task lock serializes this integration; the unique constraint also
    # rejects races. A failed batch is replayed from the last completed window.
    SecurityEventReference.objects.bulk_create(list(unique.values()), batch_size=100)
    return len(unique)


def sync_wazuh_events(integration):
    """Import a snapshot in pages; failures replay the durable window idempotently."""
    started = time.monotonic()
    now = timezone.now()
    if integration.events_synced_until is None:
        integration.events_synced_until = now - timedelta(minutes=10)
        integration.save(update_fields=["events_synced_until"])
    target = now - timedelta(minutes=1)  # Allow indexing to settle before advancing.
    count, pages = 0, 0
    while integration.events_synced_until < target:
        since = integration.events_synced_until - timedelta(minutes=2)
        until = min(target, integration.events_synced_until + timedelta(minutes=5))
        cursor = None
        try:
            while True:
                if time.monotonic() - started > 220 or pages >= 1000:
                    raise ConnectorError("Wazuh import budget exceeded; checkpoint retained for retry.")
                if not Integration.objects.filter(pk=integration.pk, enabled=True, approved=True).exists():
                    raise ConnectorError("Wazuh integration was disabled or approval was revoked.")
                page = engine_request(
                    integration,
                    "fetch_events",
                    since=since.isoformat(),
                    until=until.isoformat(),
                    scroll_id=cursor,
                )
                pages += 1
                cursor = page.get("scroll_id") or cursor
                rows = page.get("items")
                if not isinstance(rows, list) or len(rows) > 500 or (rows and not cursor):
                    raise ConnectorError("Invalid Wazuh event page.")
                if not rows:
                    updated = Integration.objects.filter(
                        pk=integration.pk, enabled=True, approved=True
                    ).update(
                        events_synced_until=until,
                    )
                    if not updated:
                        raise ConnectorError("Wazuh integration approval was revoked during import.")
                    integration.events_synced_until = until
                    break
                count += import_wazuh_events(integration, rows)
        finally:
            if cursor:
                try:
                    engine_request(integration, "clear_events", scroll_id=cursor)
                except Exception:
                    # The short-lived context expires even if cleanup fails.
                    logger.warning("Wazuh scroll cleanup failed; context will expire.")
    return count
