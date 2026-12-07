from django.conf import settings
from django.db import models
from .base import TenantModel, UUIDModel
from .assets import Asset, ScanJob


class CVERecord(UUIDModel):
    cve_id = models.CharField(max_length=30, unique=True)
    description = models.TextField(blank=True)
    cvss = models.DecimalField(max_digits=4, decimal_places=2, null=True)
    vector = models.CharField(max_length=200, blank=True)
    cwe = models.CharField(max_length=120, blank=True)
    epss = models.DecimalField(max_digits=7, decimal_places=6, null=True)
    percentile = models.DecimalField(max_digits=7, decimal_places=6, null=True)
    kev = models.BooleanField(default=False)
    published = models.DateTimeField(null=True)
    modified = models.DateTimeField(null=True)
    references = models.JSONField(default=list, blank=True)
    vendor_product = models.JSONField(default=list)
    kev_details = models.JSONField(default=dict)
    enriched_at = models.DateTimeField(null=True)

    def __str__(self):
        return self.cve_id


FINDING_STATUSES = (
    "NEW",
    "TRIAGED",
    "CONFIRMED",
    "IN_PROGRESS",
    "RISK_ACCEPTED",
    "FALSE_POSITIVE",
    "REMEDIATED",
    "VERIFICATION_PENDING",
    "VERIFIED_FIXED",
    "REOPENED",
)


class Finding(TenantModel):
    asset = models.ForeignKey(Asset, on_delete=models.PROTECT, related_name="findings")
    fingerprint = models.CharField(max_length=64)
    title = models.CharField(max_length=250)
    description = models.TextField(blank=True)
    source = models.CharField(max_length=30)
    source_ids = models.JSONField(default=dict)
    cve = models.ForeignKey(CVERecord, on_delete=models.SET_NULL, null=True, blank=True)
    cwe = models.CharField(max_length=50, blank=True)
    component = models.CharField(max_length=200, blank=True)
    location = models.CharField(max_length=500, blank=True)
    cvss = models.DecimalField(max_digits=4, decimal_places=2, default=0)
    epss = models.DecimalField(max_digits=7, decimal_places=6, default=0)
    kev = models.BooleanField(default=False)
    risk_score = models.DecimalField(max_digits=5, decimal_places=2, default=0)
    risk_explanation = models.JSONField(default=dict)
    severity = models.CharField(max_length=20, default="INFORMATIONAL")
    status = models.CharField(
        max_length=30, choices=[(x, x.replace("_", " ").title()) for x in FINDING_STATUSES], default="NEW"
    )
    evidence = models.TextField(blank=True)
    evidence_hash = models.CharField(max_length=64, blank=True)
    recommendation = models.TextField(blank=True)
    references = models.JSONField(default=list, blank=True)
    assigned_to = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True
    )
    sla_deadline = models.DateTimeField(null=True)
    first_seen = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(auto_now_add=True)
    detections = models.PositiveIntegerField(default=1)
    last_scan = models.ForeignKey(ScanJob, on_delete=models.SET_NULL, null=True)
    is_demo = models.BooleanField(default=False)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["organization", "fingerprint"], name="unique_finding_fingerprint")
        ]
        indexes = [models.Index(fields=["organization", "severity", "status"])]
        ordering = ["-risk_score", "-last_seen"]

    def __str__(self):
        return self.title


class FindingHistory(TenantModel):
    finding = models.ForeignKey(Finding, on_delete=models.PROTECT, related_name="history")
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    old_status = models.CharField(max_length=30)
    new_status = models.CharField(max_length=30)
    note = models.TextField()

    class Meta:
        ordering = ["-created_at"]


class RiskAcceptance(TenantModel):
    finding = models.ForeignKey(Finding, on_delete=models.PROTECT, related_name="acceptances")
    reason = models.TextField()
    controls = models.TextField()
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="owned_acceptances"
    )
    approver = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="approved_acceptances"
    )
    expires_at = models.DateTimeField()
    expired = models.BooleanField(default=False)


class RemediationTask(TenantModel):
    finding = models.ForeignKey(Finding, on_delete=models.PROTECT, related_name="remediation_tasks")
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    department = models.CharField(max_length=100, blank=True)
    plan = models.TextField()
    evidence = models.TextField(blank=True)
    ticket = models.URLField(blank=True)
    due_at = models.DateTimeField(null=True)
    completed_at = models.DateTimeField(null=True)


class SecurityEventReference(TenantModel):
    asset = models.ForeignKey(Asset, on_delete=models.PROTECT, null=True, blank=True)
    timestamp = models.DateTimeField(db_index=True)
    source = models.CharField(max_length=30)
    source_event_id = models.CharField(max_length=160)
    category = models.CharField(max_length=80)
    severity = models.CharField(max_length=20)
    rule = models.CharField(max_length=100, blank=True)
    title = models.CharField(max_length=250)
    description = models.TextField(blank=True)
    user = models.CharField(max_length=120, blank=True)
    process = models.CharField(max_length=200, blank=True)
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    destination_ip = models.GenericIPAddressField(null=True, blank=True)
    mitre = models.JSONField(default=list)
    raw_reference = models.CharField(max_length=300, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "source", "source_event_id"], name="unique_event_source"
            )
        ]
        ordering = ["-timestamp"]


INCIDENT_STATUSES = ("NEW", "INVESTIGATING", "CONTAINMENT", "REMEDIATION", "MONITORING", "RESOLVED", "CLOSED")


class Incident(TenantModel):
    title = models.CharField(max_length=250)
    severity = models.CharField(
        max_length=20,
        choices=[(x, x.title()) for x in ("CRITICAL", "HIGH", "MEDIUM", "LOW")],
        default="MEDIUM",
    )
    status = models.CharField(
        max_length=30, choices=[(x, x.title()) for x in INCIDENT_STATUSES], default="NEW"
    )
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    assets = models.ManyToManyField(Asset, blank=True)
    findings = models.ManyToManyField(Finding, blank=True)
    events = models.ManyToManyField(SecurityEventReference, blank=True)
    detected_at = models.DateTimeField(auto_now_add=True)
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    containment_notes = models.TextField(blank=True)
    root_cause = models.TextField(blank=True)
    remediation = models.TextField(blank=True)
    lessons_learned = models.TextField(blank=True)

    class Meta:
        indexes = [models.Index(fields=['organization', 'status', 'created_at'])]
        ordering = ["-created_at"]

    def __str__(self):
        return self.title


class IncidentTimeline(TenantModel):
    incident = models.ForeignKey(Incident, on_delete=models.PROTECT, related_name="timeline")
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    note = models.TextField()
    state = models.CharField(max_length=30)


class FeedState(UUIDModel):
    name = models.CharField(max_length=30, unique=True)
    cursor = models.DateTimeField(null=True)
    last_success = models.DateTimeField(null=True)
    last_error = models.CharField(max_length=200, blank=True)
    records = models.PositiveIntegerField(default=0)


class AgentTelemetry(TenantModel):
    agent_id = models.CharField(max_length=100)
    tool = models.CharField(max_length=100)
    action = models.CharField(max_length=100)
    target_service = models.CharField(max_length=160)
    records_accessed = models.PositiveIntegerField(default=0)
    success = models.BooleanField(default=True)
    risk = models.CharField(max_length=20, default="LOW")
    signals = models.JSONField(default=list)
