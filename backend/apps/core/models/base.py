import uuid
from django.conf import settings
from django.db import models
from django.core.exceptions import ValidationError


class UUIDModel(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True


class Organization(UUIDModel):
    name = models.CharField(max_length=160)
    slug = models.SlugField(unique=True)
    plan = models.CharField(
        max_length=20,
        choices=[(x, x.title()) for x in ("STARTER", "PROFESSIONAL", "ENTERPRISE")],
        default="STARTER",
    )
    scan_paused = models.BooleanField(default=False)
    ai_mode = models.CharField(
        max_length=40,
        default="DISABLED",
        choices=[
            (x, x.replace("_", " ").title())
            for x in ("DISABLED", "REDACTED_EXTERNAL", "LOCAL_MODEL", "CUSTOMER_APPROVED_EXTERNAL")
        ],
    )
    retention_days = models.PositiveIntegerField(default=180)
    critical_sla_days = models.PositiveIntegerField(default=7)
    notification_email = models.EmailField(blank=True)
    is_demo = models.BooleanField(default=False)

    def __str__(self):
        return self.name


ROLES = (
    "OWNER",
    "SECURITY_ADMIN",
    "SOC_ANALYST",
    "VULNERABILITY_MANAGER",
    "IT_ADMIN",
    "COMPLIANCE_MANAGER",
    "AWARENESS_MANAGER",
    "AUDITOR",
    "STANDARD_USER",
    "PLATFORM_OPERATIONS",
)


class OrganizationMembership(UUIDModel):
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="memberships")
    role = models.CharField(max_length=30, choices=[(x, x.replace("_", " ").title()) for x in ROLES])
    active = models.BooleanField(default=True)
    permission_overrides = models.ManyToManyField("auth.Permission", blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["organization", "user"], name="unique_org_member")]


class TenantQuerySet(models.QuerySet):
    def for_org(self, organization):
        if organization is None:
            raise ValueError("Explicit organization context is mandatory.")
        return self.filter(organization=organization)


class TenantModel(UUIDModel):
    organization = models.ForeignKey(Organization, on_delete=models.PROTECT)
    objects = TenantQuerySet.as_manager()

    class Meta:
        abstract = True

    def clean(self):
        super().clean()
        for field in self._meta.fields:
            if (
                isinstance(field, models.ForeignKey)
                and field.name != "organization"
                and getattr(self, field.attname, None)
            ):
                related = getattr(self, field.name)
                if hasattr(related, "organization_id") and related.organization_id != self.organization_id:
                    raise ValidationError({field.name: "Cross-organization relation is forbidden."})


class PlatformPolicy(models.Model):
    id = models.PositiveSmallIntegerField(primary_key=True, default=1, editable=False)
    scan_paused = models.BooleanField(default=False)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(id=1), name="singleton_platform_policy")]


class AuditLog(TenantModel):
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    action = models.CharField(max_length=100, db_index=True)
    object_type = models.CharField(max_length=80)
    object_id = models.CharField(max_length=64, blank=True)
    ip = models.GenericIPAddressField(null=True)
    user_agent = models.CharField(max_length=300, blank=True)
    metadata = models.JSONField(default=dict)

    class Meta:
        indexes = [models.Index(fields=['organization', 'created_at'])]
        ordering = ["-created_at"]


class Notification(TenantModel):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, null=True, blank=True)
    title = models.CharField(max_length=200)
    body = models.TextField(blank=True)
    severity = models.CharField(max_length=20, default="INFO")
    read_at = models.DateTimeField(null=True, blank=True)
    email_sent_at = models.DateTimeField(null=True, blank=True)
    dedupe_key = models.CharField(max_length=180, blank=True)

    class Meta:
        indexes = [models.Index(fields=['organization', 'user', 'read_at'])]
        ordering = ["-created_at"]


class Report(TenantModel):
    title = models.CharField(max_length=180)
    kind = models.CharField(max_length=40, default="EXECUTIVE")
    generated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    snapshot = models.JSONField(default=dict)
    sha256 = models.CharField(max_length=64, blank=True)

    class Meta:
        indexes = [models.Index(fields=['organization', 'created_at'])]


class SecurityScoreSnapshot(TenantModel):
    score = models.DecimalField(max_digits=5, decimal_places=2, null=True)
    coverage = models.DecimalField(max_digits=5, decimal_places=2, default=0)
    explanation = models.JSONField(default=dict)


class AIInteractionMetadata(TenantModel):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    provider = models.CharField(max_length=30)
    model = models.CharField(max_length=80)
    reference = models.CharField(max_length=80)
    status = models.CharField(max_length=30)
    # Never persist prompts or generated sensitive text here.
