from django.db import transaction
from django.utils import timezone
from django.core.exceptions import ValidationError
from apps.accounts.permissions import require
from apps.core.models import Incident, IncidentTimeline, INCIDENT_STATUSES
from apps.core.audit import record


@transaction.atomic
def create_incident(org, user, title, severity, asset_ids=(), finding_ids=()):
    require(user, org, "incident.write")
    from apps.core.models import Asset, Finding

    assets = list(Asset.objects.for_org(org).filter(pk__in=asset_ids))
    findings = list(Finding.objects.for_org(org).filter(pk__in=finding_ids))
    if len(assets) != len(set(asset_ids)) or len(findings) != len(set(finding_ids)):
        raise ValidationError("Invalid scoped relation.")
    incident = Incident(organization=org, title=title, severity=severity, owner=user)
    incident.full_clean()
    incident.save()
    incident.assets.set(assets)
    incident.findings.set(findings)
    IncidentTimeline.objects.create(
        organization=org, incident=incident, actor=user, note="Incident opened.", state="NEW"
    )
    record(org, user, "incident.created", incident)
    return incident


@transaction.atomic
def update_incident(incident, user, state, note):
    require(user, incident.organization, "incident.write")
    incident = Incident.objects.select_for_update().get(pk=incident.pk)
    if state not in INCIDENT_STATUSES or not note.strip():
        raise ValidationError("Choose a valid state and add an investigation note.")
    current = INCIDENT_STATUSES.index(incident.status)
    new = INCIDENT_STATUSES.index(state)
    if new > current + 1:
        raise ValidationError("Follow the incident workflow one stage at a time.")
    if state == "CLOSED" and not incident.root_cause.strip():
        raise ValidationError("Record the root cause before closure.")
    incident.status = state
    if not incident.acknowledged_at and state != "NEW":
        incident.acknowledged_at = timezone.now()
    if state == "RESOLVED":
        incident.resolved_at = timezone.now()
    incident.save()
    IncidentTimeline.objects.create(
        organization=incident.organization, incident=incident, actor=user, note=note, state=state
    )
    record(incident.organization, user, "incident.updated", incident, {"status": state})
    return incident
