from django.core.exceptions import ValidationError, PermissionDenied
from django.db import transaction
from django.utils import timezone
from apps.accounts.permissions import require, membership
from apps.core.models import OrganizationMembership, ROLES, ScanSchedule, ScanJob
from apps.core.audit import record
from .scans import assert_authorized


@transaction.atomic
def change_membership(org, actor, row, role, active):
    require(actor, org, "team.manage")
    if row.organization_id != org.pk:
        raise PermissionDenied()
    row = OrganizationMembership.objects.select_for_update().get(pk=row.pk)
    actor_member = membership(actor, org)
    if role not in ROLES or role == "PLATFORM_OPERATIONS":
        raise ValidationError("Unsupported assignable role.")
    if (row.role == "OWNER" or role == "OWNER") and actor_member.role != "OWNER" and not actor.is_superuser:
        raise PermissionDenied("Only owners may modify ownership.")
    # Serialize owner changes on the organization to prevent two concurrent last-owner removals.
    type(org).objects.select_for_update().get(pk=org.pk)
    if (
        row.role == "OWNER"
        and row.active
        and (not active or role != "OWNER")
        and OrganizationMembership.objects.filter(organization=org, role="OWNER", active=True).count() <= 1
    ):
        raise ValidationError("The last active owner cannot be removed.")
    row.role = role
    row.active = active
    row.save()
    if not active:
        from apps.accounts.models import APIToken

        APIToken.objects.filter(user=row.user, organization=org, revoked_at__isnull=True).update(
            revoked_at=timezone.now()
        )
        ScanJob.objects.for_org(org).filter(requested_by=row.user, state__in=["QUEUED", "RUNNING"]).update(
            cancel_requested=True
        )
    record(org, actor, "team.membership_changed", row, {"role": role, "active": active})
    return row


def schedule_assessment(org, user, asset, profile, interval_hours):
    require(user, org, "schedule.manage")
    require(user, org, "scan.run")
    if asset.organization_id != org.pk:
        raise PermissionDenied()
    if profile.intrusiveness != "PASSIVE":
        raise ValidationError(
            "Recurring assessments are limited to passive profiles; active jobs require fresh confirmation."
        )
    if not 1 <= int(interval_hours) <= 720:
        raise ValidationError("The interval must be between 1 and 720 hours.")
    auth = asset.authorizations.filter(revoked_at__isnull=True, expires_at__gt=timezone.now()).first()
    assert_authorized(asset, profile, auth)
    row = ScanSchedule.objects.create(
        organization=org,
        asset=asset,
        profile=profile,
        owner=user,
        interval_hours=int(interval_hours),
        next_run=timezone.now(),
    )
    record(org, user, "scan.schedule_created", row)
    return row
