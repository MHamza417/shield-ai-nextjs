import hashlib
import json
from datetime import timedelta
from django.db import transaction
from django.core.exceptions import ValidationError
from django.utils import timezone
from apps.accounts.permissions import require
from apps.core.models import (
    Asset,
    Organization,
    PlatformPolicy,
    ScanJob,
    Integration,
    ScannerResult,
    Notification,
)
from apps.core.audit import record
from apps.core.crypto import decrypt
from shield_domain.workflow import check_authorization, PolicyError
from integrations.base import ConnectorError
from .gateway import rpc
from .findings import import_finding, snapshot_score


def profile_data(profile):
    return {
        k: getattr(profile, k)
        for k in (
            "slug",
            "engine",
            "max_rps",
            "max_concurrency",
            "timeout_seconds",
            "max_requests",
            "production_allowed",
            "authentication_allowed",
            "intrusiveness",
            "allowed_plugins",
            "policy",
        )
    }


def assert_authorized(asset, profile, auth, *, confirmed=False):
    global_policy, _ = PlatformPolicy.objects.get_or_create(pk=1)
    org = Organization.objects.get(pk=asset.organization_id)
    if not profile.enabled:
        raise PolicyError("This scan profile is disabled.")
    if auth and auth.scope != (asset.url or asset.network_range or asset.ip or asset.hostname):
        raise PolicyError("Target scope changed; renew authorization.")
    check_authorization(
        {"state": asset.state, "environment": asset.environment, "asset_type": asset.asset_type},
        {
            "revoked": bool(auth.revoked_at),
            "expires_at": auth.expires_at,
            "approved_profiles": auth.approved_profiles,
            "enhanced": auth.enhanced,
        }
        if auth
        else None,
        profile_data(profile),
        global_paused=global_policy.scan_paused,
        org_paused=org.scan_paused,
        confirmed=confirmed,
    )
    window = profile.policy.get("utc_hours")
    if window and timezone.now().hour not in window:
        raise PolicyError("Outside the approved UTC maintenance window.")
    if profile.authentication_allowed and not window:
        raise PolicyError("Authenticated scans require an approved maintenance window.")


@transaction.atomic
def queue_scan(asset, profile, user, confirmed=False):
    require(user, asset.organization, "scan.run")
    org = Organization.objects.select_for_update().get(pk=asset.organization_id)
    asset = Asset.objects.select_for_update().get(pk=asset.pk)
    auth = asset.authorizations.filter(revoked_at__isnull=True, expires_at__gt=timezone.now()).first()
    assert_authorized(asset, profile, auth, confirmed=confirmed)
    if org.scanjob_set.filter(state__in=["QUEUED", "RUNNING", "CANCELLING"]).count() >= 3:
        raise PolicyError("Organization scan concurrency limit reached.")
    if org.scanjob_set.filter(created_at__gte=timezone.now() - timedelta(hours=1)).count() >= 10:
        raise PolicyError("Organization scan request rate limit reached.")
    month = timezone.now().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    limit = {"STARTER": 100, "PROFESSIONAL": 1000, "ENTERPRISE": 20000}[org.plan]
    if org.scanjob_set.filter(created_at__gte=month).count() >= limit:
        raise PolicyError("Monthly scan plan limit reached.")
    if (
        profile.engine != "BUILTIN"
        and not Integration.objects.for_org(org)
        .filter(kind=profile.engine, enabled=True, approved=True)
        .exists()
    ):
        raise PolicyError("The selected scanner is not configured and approved.")
    job = ScanJob.objects.create(
        organization=org,
        asset=asset,
        profile=profile,
        authorization=auth,
        requested_by=user,
        confirmed=confirmed,
    )
    record(org, user, "scan.queued", job)
    from apps.core.tasks import run_scan

    transaction.on_commit(lambda: run_scan.delay(str(job.pk)))
    return job


def envelope(job, operation):
    payload = {
        "operation": operation,
        "target": job.authorization.scope,
        "engine": job.profile.engine,
        "job_id": str(job.pk),
        "organization_id": str(job.organization_id),
        "profile": profile_data(job.profile),
        "authorization": {
            "scope": job.authorization.scope,
            "expires_at": job.authorization.expires_at.isoformat(),
        },
        "remote_id": job.remote_id,
    }
    if job.profile.engine != "BUILTIN":
        integration = Integration.objects.for_org(job.organization).get(kind=job.profile.engine)
        if operation != "cancel_scan" and not (integration.enabled and integration.approved):
            raise PolicyError("Scanner approval was withdrawn.")
        payload["config"] = {**integration.config, "enabled": True, "endpoint": integration.endpoint}
        payload["secrets"] = decrypt(integration.ciphertext)
    return payload


def finish(job, result):
    with transaction.atomic():
        job = (
            ScanJob.objects.select_for_update()
            .select_related("asset", "authorization", "profile", "organization")
            .get(pk=job.pk)
        )
        if job.state == "COMPLETED":
            return
        assert_authorized(job.asset, job.profile, job.authorization, confirmed=job.confirmed)
        if job.cancel_requested:
            raise PolicyError("Scan cancellation requested.")
        findings = result.get("findings", [])
        if len(findings) > 5000:
            raise ValidationError("Scanner result count limit exceeded.")
        for finding in findings:
            import_finding(job, finding)
        ScannerResult.objects.get_or_create(
            organization=job.organization,
            scan=job,
            defaults={
                "engine": job.profile.engine,
                "normalized_count": len(findings),
                "checksum": hashlib.sha256(
                    json.dumps(result, sort_keys=True, default=str).encode()
                ).hexdigest(),
            },
        )
        job.summary = result.get("summary", {})
        job.state = "COMPLETED"
        job.progress = 100
        job.finished_at = timezone.now()
        job.save()
        job.asset.last_scan = job.finished_at
        job.asset.last_seen = job.finished_at
        job.asset.save(update_fields=["last_scan", "last_seen", "updated_at"])
        record(job.organization, job.requested_by, "scan.completed", job, {"findings": len(findings)})
        Notification.objects.create(
            organization=job.organization,
            title="Assessment completed",
            body=f"{job.asset.name}: {len(findings)} observations.",
        )
        snapshot_score(job.organization)


def execute(job_id):
    with transaction.atomic():
        job = (
            ScanJob.objects.select_for_update()
            .select_related("asset", "profile", "authorization", "organization", "requested_by")
            .get(pk=job_id)
        )
        if job.state != "QUEUED":
            return
        try:
            require(job.requested_by, job.organization, "scan.run")
            assert_authorized(job.asset, job.profile, job.authorization, confirmed=job.confirmed)
            if job.cancel_requested:
                raise PolicyError("Scan cancelled before execution.")
        except (PolicyError, Exception):
            # Mark failed safely; permission errors must never reach a scanner.
            job.state = "CANCELLED" if job.cancel_requested else "REJECTED"
            job.error = "Authorization or execution policy rejected this scan."
            job.finished_at = timezone.now()
            job.save()
            return
        # Dedicated engines cannot be shared by two jobs or organizations concurrently.
        if job.profile.engine != "BUILTIN":
            Integration.objects.select_for_update().get(
                organization=job.organization, kind=job.profile.engine
            )
            if (
                ScanJob.objects.filter(
                    profile__engine=job.profile.engine, state__in=["RUNNING", "CANCELLING"]
                )
                .exclude(pk=job.pk)
                .exists()
            ):
                return
        job.state = "RUNNING"
        job.started_at = timezone.now()
        job.save()
        record(job.organization, job.requested_by, "scan.started", job)
    try:
        if job.profile.engine == "BUILTIN":
            finish(job, rpc(envelope(job, "posture")))
        else:
            result = rpc(envelope(job, "create_scan"))
            job.remote_id = result["remote_id"]
            job.save(update_fields=["remote_id", "updated_at"])
            rpc(envelope(job, "start_scan"))
    except (ConnectorError, PolicyError, ValidationError) as exc:
        job.refresh_from_db()
        job.state = "CANCELLING" if job.remote_id else "FAILED"
        job.error = str(exc)[:250]
        job.finished_at = timezone.now() if not job.remote_id else None
        job.save()
        Notification.objects.create(
            organization=job.organization,
            title="Assessment could not complete",
            body=job.error,
            severity="WARNING",
        )


def poll(job):
    job.refresh_from_db()
    try:
        assert_authorized(job.asset, job.profile, job.authorization, confirmed=job.confirmed)
        require(job.requested_by, job.organization, "scan.run")
    except Exception:
        job.cancel_requested = True
    timed_out = (
        job.started_at and (timezone.now() - job.started_at).total_seconds() > job.profile.timeout_seconds
    )
    if job.cancel_requested or timed_out or job.state == "CANCELLING":
        job.state = "CANCELLING"
        job.save(update_fields=["state", "cancel_requested", "updated_at"])
        if job.remote_id:
            rpc(envelope(job, "cancel_scan"))
        job.state = "TIMED_OUT" if timed_out else "CANCELLED"
        job.finished_at = timezone.now()
        job.save()
        return
    if job.profile.engine == "BUILTIN":
        if timed_out:
            job.state = "TIMED_OUT"
            job.save()
        return
    status = rpc(envelope(job, "get_scan_status"))
    if status["state"] == "COMPLETED":
        finish(
            job,
            {
                "findings": rpc(envelope(job, "fetch_findings")),
                "summary": {
                    "engine": job.profile.engine,
                    "coverage_incomplete": status.get("coverage_incomplete", False),
                    "budget": status.get("budget", {}),
                },
            },
        )
    elif status["state"] in {"FAILED", "CANCELLED"}:
        job.state = status["state"]
        job.finished_at = timezone.now()
        job.save()
    else:
        job.progress = min(int(status.get("progress", 0)), 99)
        job.save(update_fields=["progress", "updated_at"])


def cancel(job, user):
    require(user, job.organization, "scan.run")
    if job.state not in {"QUEUED", "RUNNING", "CANCELLING"}:
        raise ValidationError("This scan is already finished.")
    job.cancel_requested = True
    job.save(update_fields=["cancel_requested", "updated_at"])
    record(job.organization, user, "scan.cancel_requested", job)
    if job.state == "QUEUED":
        job.state = "CANCELLED"
        job.finished_at = timezone.now()
        job.save()
