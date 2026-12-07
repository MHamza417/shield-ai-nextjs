from django.db import models
from django.conf import settings
from .base import UUIDModel, TenantModel
from .findings import Finding


class ComplianceFramework(UUIDModel):
    name = models.CharField(max_length=100, unique=True)
    version = models.CharField(max_length=30)
    source = models.URLField()
    description = models.TextField(blank=True)

    def __str__(self):
        return self.name


class ComplianceControl(UUIDModel):
    framework = models.ForeignKey(ComplianceFramework, on_delete=models.PROTECT, related_name="controls")
    code = models.CharField(max_length=40)
    title = models.CharField(max_length=200)
    guidance = models.TextField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["framework", "code"], name="unique_framework_control")]

    def __str__(self):
        return f"{self.code} · {self.title}"


class ComplianceAssessment(TenantModel):
    control = models.ForeignKey(ComplianceControl, on_delete=models.PROTECT)
    state = models.CharField(
        max_length=30,
        choices=[
            (x, x.replace("_", " ").title())
            for x in ("NOT_IMPLEMENTED", "PARTIALLY_IMPLEMENTED", "IMPLEMENTED", "NOT_APPLICABLE")
        ],
        default="NOT_IMPLEMENTED",
    )
    evidence = models.TextField(blank=True)
    findings = models.ManyToManyField(Finding, blank=True)
    assessed_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    review_due = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["organization", "control"], name="unique_control_assessment")
        ]


class Webhook(TenantModel):
    name = models.CharField(max_length=100)
    url = models.URLField(blank=True)
    secret_ciphertext = models.TextField()
    enabled = models.BooleanField(default=False)
    direction = models.CharField(
        max_length=10, choices=[("INBOUND", "Inbound"), ("OUTBOUND", "Outbound")], default="INBOUND"
    )


class WebhookReceipt(TenantModel):
    webhook = models.ForeignKey(Webhook, on_delete=models.PROTECT)
    nonce = models.CharField(max_length=100)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["webhook", "nonce"], name="unique_webhook_nonce")]


class WebhookDelivery(TenantModel):
    webhook = models.ForeignKey(Webhook, on_delete=models.PROTECT)
    event = models.CharField(max_length=80)
    state = models.CharField(max_length=30, default="PENDING")
    attempts = models.PositiveSmallIntegerField(default=0)
    next_attempt = models.DateTimeField(null=True)
    last_status = models.PositiveIntegerField(null=True)
