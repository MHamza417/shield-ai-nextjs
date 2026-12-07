from django.conf import settings
from django.db import models
from .base import TenantModel, UUIDModel
import secrets


def verification_token():
    return secrets.token_urlsafe(32)


ASSET_STATES = ("UNVERIFIED", "VERIFICATION_PENDING", "VERIFIED", "SCAN_AUTHORIZED", "SUSPENDED", "REVOKED")
ASSET_TYPES = (
    "DOMAIN",
    "WEBSITE",
    "WEB_APPLICATION",
    "API",
    "IP_ADDRESS",
    "SERVER",
    "WORKSTATION",
    "CLOUD_ACCOUNT",
    "CONTAINER",
    "NETWORK_RANGE",
    "EMAIL_DOMAIN",
    "REPOSITORY",
    "OTHER",
)


class Asset(TenantModel):
    name = models.CharField(max_length=160)
    asset_type = models.CharField(
        max_length=30, choices=[(x, x.replace("_", " ").title()) for x in ASSET_TYPES], default="WEBSITE"
    )
    hostname = models.CharField(max_length=253, blank=True)
    url = models.URLField(max_length=2048, blank=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    network_range = models.CharField(max_length=50, blank=True)
    environment = models.CharField(
        max_length=20,
        choices=[(x, x.title()) for x in ("PRODUCTION", "STAGING", "DEVELOPMENT", "LAB")],
        default="PRODUCTION",
    )
    criticality = models.CharField(
        max_length=20,
        choices=[(x, x.replace("_", " ").title()) for x in ("LOW", "MEDIUM", "HIGH", "MISSION_CRITICAL")],
        default="MEDIUM",
    )
    internet_facing = models.BooleanField(default=True)
    state = models.CharField(
        max_length=30, choices=[(x, x.replace("_", " ").title()) for x in ASSET_STATES], default="UNVERIFIED"
    )
    verification_token = models.CharField(max_length=100, default=verification_token, editable=False)
    business_owner = models.CharField(max_length=160, blank=True)
    technical_owner = models.CharField(max_length=160, blank=True)
    tags = models.JSONField(default=list, blank=True)
    notes = models.TextField(blank=True)
    last_seen = models.DateTimeField(null=True, blank=True)
    last_scan = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["name"]
        indexes = [models.Index(fields=["organization", "state"])]

    def __str__(self):
        return self.name


class AssetVerification(TenantModel):
    asset = models.ForeignKey(Asset, on_delete=models.PROTECT, related_name="verifications")
    method = models.CharField(
        max_length=20, choices=[(x, x) for x in ("DNS", "HTTP", "AGENT", "CLOUD", "MANUAL")]
    )
    successful = models.BooleanField(default=False)
    evidence = models.TextField(blank=True)
    verified_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)


class AssetAuthorization(TenantModel):
    asset = models.ForeignKey(Asset, on_delete=models.PROTECT, related_name="authorizations")
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    method = models.CharField(max_length=20, default="VERIFIED_OWNERSHIP")
    evidence = models.TextField()
    scope = models.CharField(max_length=2048)
    approved_profiles = models.JSONField(default=list)
    enhanced = models.BooleanField(default=False)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]


class Integration(TenantModel):
    kind = models.CharField(
        max_length=30,
        choices=[
            (x, x)
            for x in (
                "WAZUH",
                "GREENBONE",
                "ZAP",
                "TENABLE",
                "BURP",
                "CLAMAV",
                "HIBP",
                "VIRUSTOTAL",
                "SHODAN",
                "CENSYS",
                "JIRA",
                "GITHUB",
                "SERVICENOW",
                "WEBHOOK",
            )
        ],
    )
    name = models.CharField(max_length=140)
    endpoint = models.URLField(max_length=500, blank=True)
    enabled = models.BooleanField(default=False)
    approved = models.BooleanField(default=False)
    ciphertext = models.TextField(blank=True)
    config = models.JSONField(default=dict, blank=True)
    health = models.CharField(max_length=30, default="NOT_CONFIGURED")
    last_checked = models.DateTimeField(null=True, blank=True)
    last_error = models.CharField(max_length=200, blank=True)
    # A completed Wazuh time window, never advanced after a partial/failed import.
    events_synced_until = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["organization", "kind"], name="unique_tenant_integration")
        ]

    def __str__(self):
        return self.name


class Endpoint(TenantModel):
    asset = models.OneToOneField(
        Asset, on_delete=models.PROTECT, related_name="endpoint", null=True, blank=True
    )
    integration = models.ForeignKey(Integration, on_delete=models.PROTECT, related_name="endpoints")
    remote_id = models.CharField(max_length=80)
    name = models.CharField(max_length=160)
    os = models.CharField(max_length=180, blank=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    status = models.CharField(max_length=30, default="NEVER_CONNECTED")
    agent_version = models.CharField(max_length=80, blank=True)
    last_heartbeat = models.DateTimeField(null=True, blank=True)
    inventory = models.JSONField(default=dict)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["integration", "remote_id"], name="unique_endpoint_remote")
        ]


class ScanProfile(UUIDModel):
    slug = models.SlugField(unique=True)
    name = models.CharField(max_length=160)
    engine = models.CharField(max_length=30, default="BUILTIN")
    description = models.TextField()
    max_rps = models.PositiveIntegerField(default=1)
    max_concurrency = models.PositiveSmallIntegerField(default=1)
    timeout_seconds = models.PositiveIntegerField(default=900)
    max_requests = models.PositiveIntegerField(default=100)
    production_allowed = models.BooleanField(default=True)
    authentication_allowed = models.BooleanField(default=False)
    intrusiveness = models.CharField(max_length=20, default="PASSIVE")
    allowed_plugins = models.JSONField(default=list)
    policy = models.JSONField(default=dict)
    enabled = models.BooleanField(default=True)

    def __str__(self):
        return self.name


class ScanJob(TenantModel):
    asset = models.ForeignKey(Asset, on_delete=models.PROTECT, related_name="scans")
    profile = models.ForeignKey(ScanProfile, on_delete=models.PROTECT)
    authorization = models.ForeignKey(AssetAuthorization, on_delete=models.PROTECT)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    state = models.CharField(max_length=30, default="QUEUED", db_index=True)
    progress = models.PositiveSmallIntegerField(default=0)
    confirmed = models.BooleanField(default=False)
    remote_id = models.CharField(max_length=180, blank=True)
    celery_id = models.CharField(max_length=80, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    error = models.CharField(max_length=250, blank=True)
    cancel_requested = models.BooleanField(default=False)
    summary = models.JSONField(default=dict)

    class Meta:
        indexes = [models.Index(fields=['organization', 'state', 'created_at'])]
        ordering = ["-created_at"]


class ScannerResult(TenantModel):
    scan = models.OneToOneField(ScanJob, on_delete=models.PROTECT)
    engine = models.CharField(max_length=30)
    normalized_count = models.PositiveIntegerField(default=0)
    checksum = models.CharField(max_length=64)
    external_reference = models.CharField(max_length=300, blank=True)


class ScanSchedule(TenantModel):
    asset = models.ForeignKey(Asset, on_delete=models.PROTECT)
    profile = models.ForeignKey(ScanProfile, on_delete=models.PROTECT)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    interval_hours = models.PositiveIntegerField(default=24)
    next_run = models.DateTimeField()
    enabled = models.BooleanField(default=True)

    class Meta:
        indexes = [models.Index(fields=['enabled', 'next_run'])]


class UptimeMonitor(TenantModel):
    asset = models.OneToOneField(Asset, on_delete=models.PROTECT)
    interval_minutes = models.PositiveIntegerField(default=5)
    enabled = models.BooleanField(default=True)
    expected_status = models.PositiveIntegerField(default=200)
    expected_hash = models.CharField(max_length=64, blank=True)
    last_checked = models.DateTimeField(null=True, blank=True)
    last_up = models.BooleanField(null=True)

    class Meta:
        indexes = [models.Index(fields=['enabled', 'last_checked'])]


class UptimeCheck(TenantModel):
    monitor = models.ForeignKey(UptimeMonitor, on_delete=models.PROTECT, related_name="checks")
    available = models.BooleanField()
    response_ms = models.PositiveIntegerField(null=True)
    status_code = models.PositiveIntegerField(null=True)
    content_sha256 = models.CharField(max_length=64, blank=True)
    details = models.JSONField(default=dict)


class CertificateMonitor(TenantModel):
    asset = models.OneToOneField(Asset, on_delete=models.PROTECT)
    issuer = models.CharField(max_length=250, blank=True)
    expires_at = models.DateTimeField(null=True)
    fingerprint = models.CharField(max_length=64, blank=True)
    valid = models.BooleanField(default=False)
    details = models.JSONField(default=dict)
