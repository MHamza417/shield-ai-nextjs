import hashlib
import io
import os
import secrets
import uuid
from pathlib import Path
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone
from django.core.mail import send_mail
from apps.accounts.permissions import require
from apps.core.models import (
    EmailAnalysis,
    EmailIndicator,
    QuarantinedAttachment,
    PhishingCampaign,
    PhishingCampaignRecipient,
    AwarenessEvent,
    OrganizationMembership,
    Notification,
)
from apps.core.crypto import encrypt, decrypt
from apps.core.audit import record
from shield_domain.phishing import analyze, MAX_EMAIL, EmailRejected


def save_private(raw):
    root = settings.PRIVATE_MEDIA_ROOT
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    name = str(uuid.uuid4()) + ".quarantine"
    path = root / name
    with path.open("xb") as f:
        f.write(raw)
    path.chmod(0o600)
    return name


def read_private(name):
    if not name or Path(name).name != name:
        raise ValidationError("Invalid private file reference.")
    path = (settings.PRIVATE_MEDIA_ROOT / name).resolve()
    if path.parent != settings.PRIVATE_MEDIA_ROOT.resolve():
        raise ValidationError("Invalid private file location.")
    return path


def upload_email(org, user, uploaded):
    require(user, org, "phishing.write")
    if not uploaded.name.lower().endswith(".eml") or uploaded.size > MAX_EMAIL:
        raise ValidationError("Upload an .eml file of at most 10 MiB.")
    raw = uploaded.read(MAX_EMAIL + 1)
    # Validate inert MIME before persisting; worker repeats it before analysis.
    try:
        analyze(raw)
    except (EmailRejected, RecursionError) as exc:
        raise ValidationError("The email is invalid or exceeds parsing limits.") from exc
    name = save_private(raw)
    item = EmailAnalysis.objects.create(
        organization=org, reported_by=user, raw_path=name, sha256=hashlib.sha256(raw).hexdigest()
    )
    record(org, user, "phishing.uploaded", item)
    from apps.core.tasks import analyze_email_task

    transaction.on_commit(lambda: analyze_email_task.delay(str(item.pk)))
    return item


@transaction.atomic
def analyze_record(pk):
    email = EmailAnalysis.objects.select_for_update().get(pk=pk)
    if email.state == "COMPLETED":
        return email
    raw = read_private(email.raw_path).read_bytes()
    try:
        # An uploaded .eml does not establish the origin of Authentication-Results.
        data = analyze(raw, trusted_authserv_ids=())
        attachments = data.pop("attachments")
        email.subject = data["subject"]
        email.sender = data["sender"]
        email.sender_domain = data["sender_domain"]
        email.classification = data["classification"]
        email.risk = data["risk"]
        email.campaign_fingerprint = data["campaign_fingerprint"]
        email.analysis = data
        email.indicators.all().delete()
        for url in data["urls"]:
            EmailIndicator.objects.create(
                organization=email.organization,
                email=email,
                kind="URL",
                value=url["value"],
                signals=url["signals"],
            )
        for a in attachments:
            content = a.pop("data")
            row = QuarantinedAttachment.objects.create(
                organization=email.organization,
                email=email,
                filename=a["filename"],
                mime=a["mime"],
                size=a["size"],
                sha256=a["sha256"],
                unsafe=a["unsafe"],
                storage_path=save_private(content),
            )
            scan_attachment(row, content)
        email.state = "COMPLETED"
        email.save()
        if email.risk >= 45:
            Notification.objects.create(
                organization=email.organization,
                title="Suspicious email needs review",
                body=email.subject[:200],
                severity="HIGH",
            )
        record(
            email.organization,
            email.reported_by,
            "phishing.analyzed",
            email,
            {"classification": email.classification},
        )
    except (EmailRejected, RecursionError):
        email.state = "FAILED"
        email.analysis = {"error": "Email parsing limits exceeded or invalid message."}
        email.save()
    return email


def scan_attachment(row, content=None):
    content = content if content is not None else read_private(row.storage_path).read_bytes()
    result = {"quarantine": True, "clamav": "NOT_CONFIGURED", "yara": "NOT_CONFIGURED"}
    verdict = "UNSCANNED"
    if os.getenv("CLAMAV_HOST"):
        try:
            import clamd

            client = clamd.ClamdNetworkSocket(
                host=os.environ["CLAMAV_HOST"], port=int(os.getenv("CLAMAV_PORT", "3310")), timeout=15
            )
            output = client.instream(io.BytesIO(content))
            status = output.get("stream", ("ERROR", None))
            result["clamav"] = {"status": status[0], "signature": status[1]}
            verdict = (
                "MALICIOUS" if status[0] == "FOUND" else "NO_SIGNATURE" if status[0] == "OK" else "UNSCANNED"
            )
        except Exception:
            result["clamav"] = "UNAVAILABLE"
    try:
        import yara

        rules = yara.compile(filepath=str(settings.BASE_DIR / "fixtures" / "defensive.yar"))
        matches = [m.rule for m in rules.match(data=content, timeout=5)]
        result["yara"] = matches
        if matches:
            verdict = "SUSPICIOUS" if verdict != "MALICIOUS" else verdict
    except (ImportError, Exception):
        result["yara"] = "UNAVAILABLE"
    if row.unsafe and verdict == "NO_SIGNATURE":
        verdict = "SUSPICIOUS"
    row.verdict = verdict
    row.engine_result = result
    row.save(update_fields=["verdict", "engine_result", "updated_at"])


@transaction.atomic
def create_campaign(org, user, name, domain_asset, recipients):
    require(user, org, "awareness.manage")
    if (
        domain_asset.organization_id != org.pk
        or domain_asset.asset_type != "EMAIL_DOMAIN"
        or domain_asset.state not in {"VERIFIED", "SCAN_AUTHORIZED"}
    ):
        raise ValidationError("Choose a verified organization email domain.")
    members = list(
        OrganizationMembership.objects.for_org(org)
        if hasattr(OrganizationMembership.objects, "for_org")
        else OrganizationMembership.objects.filter(
            organization=org, active=True, user_id__in=recipients
        ).select_related("user")
    )
    if not recipients or len(members) != len(set(str(x) for x in recipients)):
        raise ValidationError("Every recipient must be an active member of this organization.")
    domain = domain_asset.hostname.lower()
    if any(m.user.email.rsplit("@", 1)[-1].lower() != domain for m in members):
        raise ValidationError("All recipients must belong to the verified email domain.")
    campaign = PhishingCampaign.objects.create(
        organization=org, name=name, email_domain=domain_asset, owner=user
    )
    for member in members:
        token = secrets.token_urlsafe(32)
        PhishingCampaignRecipient.objects.create(
            organization=org,
            campaign=campaign,
            user=member.user,
            token_hash=hashlib.sha256(token.encode()).hexdigest(),
            token_ciphertext=encrypt({"token": token}),
        )
    record(org, user, "awareness.created", campaign, {"recipients": len(members)})
    return campaign


@transaction.atomic
def approve_campaign(campaign, user):
    require(user, campaign.organization, "awareness.approve")
    campaign = PhishingCampaign.objects.select_for_update().get(pk=campaign.pk)
    if campaign.state != "DRAFT":
        raise ValidationError("Campaign is not in draft state.")
    if campaign.owner_id == user.pk and not campaign.organization.is_demo:
        raise ValidationError("A second organization security administrator must approve this campaign.")
    if campaign.email_domain.state not in {"VERIFIED", "SCAN_AUTHORIZED"}:
        raise ValidationError("Email domain verification was revoked.")
    campaign.approver = user
    campaign.state = "APPROVED"
    campaign.save()
    record(campaign.organization, user, "awareness.approved", campaign)


@transaction.atomic
def launch_campaign(campaign, user):
    require(user, campaign.organization, "awareness.manage")
    campaign = PhishingCampaign.objects.select_for_update().get(pk=campaign.pk)
    if campaign.state != "APPROVED" or not campaign.approver_id:
        raise ValidationError("Campaign approval is required.")
    campaign.state = "SENDING"
    campaign.launched_at = timezone.now()
    campaign.save()
    record(campaign.organization, user, "awareness.launched", campaign)
    from apps.core.tasks import send_awareness_batch

    transaction.on_commit(lambda: send_awareness_batch.delay(str(campaign.pk)))


def send_campaign_batch(campaign_id):
    # Bounded to ten messages per beat interval; no bulk recipient delivery.
    campaign = PhishingCampaign.objects.get(pk=campaign_id)
    if campaign.state != "SENDING":
        return
    if campaign.email_domain.state not in {"VERIFIED", "SCAN_AUTHORIZED"}:
        campaign.state = "PAUSED"
        campaign.save()
        return
    for row in campaign.recipients.filter(delivery_state="PENDING", suppressed=False).select_related("user")[
        :10
    ]:
        if not PhishingCampaignRecipient.objects.filter(pk=row.pk, delivery_state="PENDING").update(
            delivery_state="SENDING"
        ):
            continue
        if not OrganizationMembership.objects.filter(
            organization=campaign.organization, user=row.user, active=True
        ).exists():
            row.delivery_state = "SUPPRESSED"
            row.suppressed = True
            row.save()
            continue
        if row.user.email.rsplit("@", 1)[-1].lower() != campaign.email_domain.hostname.lower():
            row.delivery_state = "SUPPRESSED"
            row.suppressed = True
            row.save()
            continue
        token = decrypt(row.token_ciphertext)["token"]
        link = settings.APP_BASE_URL + "/training/" + token + "/"
        try:
            send_mail(
                "Your security awareness check-in",
                f"Your organization has approved a short security awareness exercise.\n\nReview the training: {link}\n\nThis exercise never asks for a password. You can suppress future reminders on the training page.",
                settings.DEFAULT_FROM_EMAIL,
                [row.user.email],
                fail_silently=False,
            )
            row.delivery_state = "ACCEPTED_BY_SMTP"
            row.sent_at = timezone.now()
        except Exception:
            row.delivery_state = "FAILED"
        row.save()
    if not campaign.recipients.filter(delivery_state__in=["PENDING", "SENDING"], suppressed=False).exists():
        campaign.state = "ACTIVE"
        campaign.save()


def record_awareness(row, kind):
    if kind not in {"CLICKED", "COMPLETED", "REPORTED", "SUPPRESSED"}:
        raise ValidationError("Unsupported training event.")
    field = {"CLICKED": "clicked_at", "COMPLETED": "completed_at", "REPORTED": "reported_at"}.get(kind)
    if field and not getattr(row, field):
        setattr(row, field, timezone.now())
    if kind == "SUPPRESSED":
        row.suppressed = True
    row.save()
    AwarenessEvent.objects.get_or_create(organization=row.organization, recipient=row, kind=kind)
