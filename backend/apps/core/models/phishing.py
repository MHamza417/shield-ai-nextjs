from django.conf import settings
from django.db import models
from .base import TenantModel
from .assets import Asset


class EmailAnalysis(TenantModel):
    reported_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    subject = models.CharField(max_length=998, blank=True)
    sender = models.CharField(max_length=998, blank=True)
    sender_domain = models.CharField(max_length=253, blank=True)
    state = models.CharField(max_length=30, default="QUEUED")
    classification = models.CharField(max_length=30, default="PENDING")
    risk = models.PositiveSmallIntegerField(default=0)
    analysis = models.JSONField(default=dict)
    raw_path = models.CharField(max_length=100, blank=True)
    sha256 = models.CharField(max_length=64)
    campaign_fingerprint = models.CharField(max_length=64, blank=True, db_index=True)
    analyst_verdict = models.CharField(max_length=30, blank=True)
    analyst_notes = models.TextField(blank=True)
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="reviewed_emails"
    )

    class Meta:
        indexes = [models.Index(fields=['organization', 'created_at'])]
        ordering = ["-created_at"]

    def __str__(self):
        return self.subject or "Email awaiting analysis"


class EmailIndicator(TenantModel):
    email = models.ForeignKey(EmailAnalysis, on_delete=models.PROTECT, related_name="indicators")
    kind = models.CharField(max_length=20)
    value = models.CharField(max_length=2048)
    signals = models.JSONField(default=list)


class QuarantinedAttachment(TenantModel):
    email = models.ForeignKey(EmailAnalysis, on_delete=models.PROTECT, related_name="attachments")
    filename = models.CharField(max_length=180)
    mime = models.CharField(max_length=160)
    size = models.PositiveIntegerField()
    sha256 = models.CharField(max_length=64)
    storage_path = models.CharField(max_length=100)
    verdict = models.CharField(max_length=30, default="UNSCANNED")
    engine_result = models.JSONField(default=dict)
    unsafe = models.BooleanField(default=False)
    # All attachments remain quarantined; clean signatures are not a safety guarantee.


class PhishingReport(TenantModel):
    reporter = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    email = models.ForeignKey(EmailAnalysis, on_delete=models.PROTECT, null=True)
    sender = models.CharField(max_length=998, blank=True)
    subject = models.CharField(max_length=998, blank=True)
    url = models.CharField(max_length=2048, blank=True)
    notes = models.TextField(blank=True)
    state = models.CharField(max_length=30, default="NEW")


class PhishingCampaign(TenantModel):
    name = models.CharField(max_length=180)
    email_domain = models.ForeignKey(Asset, on_delete=models.PROTECT)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="awareness_owned"
    )
    approver = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, related_name="awareness_approved"
    )
    state = models.CharField(max_length=30, default="DRAFT")
    template = models.CharField(max_length=40, default="security_checkin")
    launched_at = models.DateTimeField(null=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return self.name


class PhishingCampaignRecipient(TenantModel):
    campaign = models.ForeignKey(PhishingCampaign, on_delete=models.PROTECT, related_name="recipients")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    token_hash = models.CharField(max_length=64, unique=True)
    token_ciphertext = models.TextField(blank=True)
    delivery_state = models.CharField(max_length=30, default="PENDING")
    sent_at = models.DateTimeField(null=True)
    clicked_at = models.DateTimeField(null=True)
    completed_at = models.DateTimeField(null=True)
    reported_at = models.DateTimeField(null=True)
    suppressed = models.BooleanField(default=False)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["campaign", "user"], name="unique_campaign_user")]


class AwarenessEvent(TenantModel):
    recipient = models.ForeignKey(PhishingCampaignRecipient, on_delete=models.PROTECT, related_name="events")
    kind = models.CharField(max_length=30)
    # There is deliberately no form value/password field.


class EmailDomainPosture(TenantModel):
    asset = models.OneToOneField(Asset, on_delete=models.PROTECT)
    spf = models.JSONField(default=list)
    dmarc = models.JSONField(default=list)
    mx = models.JSONField(default=list)
    dkim_selector = models.CharField(max_length=80, blank=True)
    dkim = models.JSONField(default=list)
    notes = models.JSONField(default=list)


class DomainExposure(TenantModel):
    asset = models.ForeignKey(Asset, on_delete=models.PROTECT)
    provider = models.CharField(max_length=40)
    kind = models.CharField(max_length=40)
    indicator = models.CharField(max_length=250)
    details = models.JSONField(default=dict)
    status = models.CharField(max_length=30, default="NEW")
