from datetime import timedelta
import logging
import uuid
from celery import shared_task
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone
from django.core.mail import send_mail
from django.conf import settings
from .models import (
    ScanJob,
    AssetAuthorization,
    RiskAcceptance,
    FindingHistory,
    FeedState,
    CVERecord,
    Integration,
    ScanSchedule,
    UptimeMonitor,
    Notification,
    PhishingCampaign,
)

logger = logging.getLogger("shield.tasks")


@shared_task
def run_scan(job_id):
    from .services.scans import execute

    execute(job_id)


@shared_task
def analyze_email_task(email_id):
    from .services.phishing import analyze_record

    analyze_record(email_id)


@shared_task
def send_awareness_batch(campaign_id):
    from .services.phishing import send_campaign_batch

    send_campaign_batch(campaign_id)


@shared_task(rate_limit="4/m", autoretry_for=(ConnectionError,), retry_backoff=True, max_retries=3)
def enrich_cve(cve_id):
    from .services.intelligence import enrich_one, recalculate_enriched

    try:
        enrich_one(cve_id)
        recalculate_enriched()
    except Exception as exc:
        FeedState.objects.update_or_create(
            name="NVD", defaults={"last_error": "Feed unavailable: " + type(exc).__name__}
        )


@shared_task
def sync_intelligence():
    from .services.intelligence import sync_kev, sync_epss, recalculate_enriched

    for name, function in [("CISA KEV", sync_kev), ("FIRST EPSS", sync_epss)]:
        try:
            function()
        except Exception as exc:
            FeedState.objects.update_or_create(
                name=name, defaults={"last_error": "Feed unavailable: " + type(exc).__name__}
            )
    cutoff = timezone.now() - timedelta(days=1)
    from django.db.models import Q

    for cve in CVERecord.objects.filter(
        Q(enriched_at__isnull=True) | Q(enriched_at__lt=cutoff), finding__isnull=False
    ).distinct()[:40]:
        enrich_cve.delay(cve.cve_id)
    recalculate_enriched()


@shared_task
def sync_endpoints():
    for integration_id in (
        Integration.objects.filter(kind="WAZUH", enabled=True, approved=True)
        .values_list("pk", flat=True)
        .iterator(chunk_size=100)
    ):
        sync_endpoint_integration.delay(str(integration_id))


@shared_task(time_limit=300, soft_time_limit=270)
def sync_endpoint_integration(integration_id):
    from .services.integrations import sync_wazuh, sync_wazuh_events

    # Longer than this task's hard limit. A dead worker's lease expires, letting
    # a later periodic delivery replay the last completed event window.
    lock = "wazuh-sync:" + str(integration_id)
    token = uuid.uuid4().hex
    if not cache.add(lock, token, timeout=360):
        return
    try:
        integration = Integration.objects.filter(
            pk=integration_id, kind="WAZUH", enabled=True, approved=True
        ).first()
        if integration is None:
            return
        try:
            # Persist the initial horizon even if the first inventory call fails.
            if integration.events_synced_until is None:
                integration.events_synced_until = timezone.now() - timedelta(minutes=10)
                integration.save(update_fields=["events_synced_until"])
            sync_wazuh(integration)
            sync_wazuh_events(integration)
            integration.health = "CONNECTED"
            integration.last_error = ""
        except Exception as exc:
            integration.health = "DEGRADED"
            integration.last_error = "Wazuh sync failed; checkpoint retained: " + type(exc).__name__
        integration.last_checked = timezone.now()
        integration.save(update_fields=["health", "last_error", "last_checked", "updated_at"])
    finally:
        if cache.get(lock) == token:
            cache.delete(lock)


@shared_task
def maintenance():
    # One scheduler owns a time slot, even if duplicate beat deliveries occur.
    if not cache.add("maintenance:lock", 1, timeout=55):
        return
    cache.set("worker:heartbeat", timezone.now().isoformat(), timeout=180)
    from .services.scans import poll, queue_scan
    from .services.monitoring import check_monitor

    try:
        for job in ScanJob.objects.filter(state__in=["RUNNING", "CANCELLING"]).select_related(
            "asset", "profile", "authorization", "organization", "requested_by"
        )[:100]:
            try:
                poll(job)
            except Exception as exc:
                job.error = "Polling unavailable: " + type(exc).__name__
                job.save(update_fields=["error", "updated_at"])
        for job in ScanJob.objects.filter(state="QUEUED")[:20]:
            run_scan.delay(str(job.pk))
        now = timezone.now()
        for auth in AssetAuthorization.objects.filter(
            revoked_at__isnull=True, expires_at__lte=now
        ).select_related("asset"):
            auth.asset.state = "VERIFIED"
            auth.asset.save(update_fields=["state", "updated_at"])
            auth.revoked_at = now
            auth.save(update_fields=["revoked_at", "updated_at"])
        for acceptance in RiskAcceptance.objects.filter(expired=False, expires_at__lte=now).select_related(
            "finding"
        ):
            with transaction.atomic():
                f = acceptance.finding
                if f.status == "RISK_ACCEPTED":
                    FindingHistory.objects.create(
                        organization=f.organization,
                        finding=f,
                        old_status=f.status,
                        new_status="TRIAGED",
                        note="Risk acceptance expired; review required.",
                    )
                    f.status = "TRIAGED"
                    f.save(update_fields=["status", "updated_at"])
                acceptance.expired = True
                acceptance.save(update_fields=["expired", "updated_at"])
        for schedule in ScanSchedule.objects.filter(enabled=True, next_run__lte=now).select_related(
            "asset", "profile", "owner"
        )[:100]:
            try:
                queue_scan(schedule.asset, schedule.profile, schedule.owner)
            except Exception as exc:
                Notification.objects.create(
                    organization=schedule.organization,
                    title="Scheduled assessment blocked",
                    body=type(exc).__name__,
                    severity="WARNING",
                )
            schedule.next_run = now + timedelta(hours=max(1, schedule.interval_hours))
            schedule.save()
        for monitor in UptimeMonitor.objects.filter(enabled=True).select_related("asset")[:100]:
            if monitor.last_checked and monitor.last_checked > now - timedelta(
                minutes=max(1, monitor.interval_minutes)
            ):
                continue
            try:
                check_monitor(monitor)
            except Exception as exc:
                monitor.last_checked = now
                monitor.save(update_fields=["last_checked", "updated_at"])
                Notification.objects.get_or_create(
                    organization=monitor.organization,
                    dedupe_key=f"monitor:{monitor.pk}:{now.date()}",
                    defaults={
                        "title": "Monitor check unavailable",
                        "body": type(exc).__name__,
                        "severity": "WARNING",
                    },
                )
        for campaign in PhishingCampaign.objects.filter(state="SENDING"):
            send_awareness_batch.delay(str(campaign.pk))
        from .models import Finding

        for finding in Finding.objects.filter(sla_deadline__lt=now).exclude(
            status__in=["VERIFIED_FIXED", "FALSE_POSITIVE", "RISK_ACCEPTED"]
        )[:1000]:
            Notification.objects.get_or_create(
                organization=finding.organization,
                dedupe_key=f"sla:{finding.pk}:{now.date()}",
                defaults={
                    "title": "Remediation SLA exceeded",
                    "body": finding.title,
                    "severity": finding.severity,
                },
            )
        for notification in Notification.objects.filter(
            email_sent_at__isnull=True, severity__in=["CRITICAL", "HIGH"]
        ).select_related("organization")[:20]:
            address = notification.organization.notification_email
            if not address:
                continue
            try:
                # Email contains minimal metadata. Evidence stays behind authentication.
                send_mail(
                    "Shield security notification",
                    "A security item requires review. Sign in to your Shield dashboard: "
                    + settings.APP_BASE_URL,
                    settings.DEFAULT_FROM_EMAIL,
                    [address],
                    fail_silently=False,
                )
                notification.email_sent_at = now
                notification.save(update_fields=["email_sent_at", "updated_at"])
            except Exception:
                logger.warning("notification_delivery_failed")
    finally:
        cache.delete("maintenance:lock")
