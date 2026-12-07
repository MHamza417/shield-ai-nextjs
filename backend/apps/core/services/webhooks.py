from django.db import transaction, IntegrityError
from django.core.exceptions import ValidationError
from apps.core.models import WebhookReceipt, AgentTelemetry, Notification
from apps.core.crypto import decrypt
from shield_domain.signing import verify_signature
from django.utils import timezone
from datetime import timedelta


@transaction.atomic
def receive(webhook, headers, body, payload):
    if not webhook.enabled or webhook.direction != "INBOUND":
        raise ValidationError("Webhook unavailable.")
    key = decrypt(webhook.secret_ciphertext).get("secret", "")
    if not verify_signature(key, headers, body):
        raise ValidationError("Invalid or expired webhook signature.")
    try:
        with transaction.atomic():
            WebhookReceipt.objects.create(
                organization=webhook.organization, webhook=webhook, nonce=headers.get("X-Shield-Nonce", "")
            )
    except IntegrityError:
        raise ValidationError("Replayed webhook request.") from None
    allowed = {"agent_id", "tool", "action", "target_service", "records_accessed", "success"}
    if not isinstance(payload, dict) or set(payload) - allowed:
        raise ValidationError("Unsupported telemetry fields.")
    count = payload.get("records_accessed", 0)
    if not isinstance(count, int) or isinstance(count, bool) or not 0 <= count <= 10000000:
        raise ValidationError("Invalid record count.")
    if not isinstance(payload.get("success", True), bool):
        raise ValidationError("Success must be boolean.")
    for key in ("agent_id", "tool", "action", "target_service"):
        if not isinstance(payload.get(key), str) or not 1 <= len(payload[key]) <= 100:
            raise ValidationError("Invalid telemetry identifier.")
    signals = []
    if count > 1000:
        signals.append("mass_record_access")
    if not payload.get("success", True):
        signals.append("permission_or_action_failure")
    previous = AgentTelemetry.objects.for_org(webhook.organization).filter(agent_id=payload["agent_id"])
    if previous.exists() and not previous.filter(tool=payload["tool"]).exists():
        signals.append("new_tool")
    if previous.filter(created_at__gte=timezone.now() - timedelta(minutes=1)).count() >= 100:
        signals.append("unusual_request_volume")
    row = AgentTelemetry.objects.create(
        organization=webhook.organization, **payload, risk="HIGH" if signals else "LOW", signals=signals
    )
    if signals:
        Notification.objects.create(
            organization=webhook.organization,
            title="Agent telemetry needs review",
            body=", ".join(signals),
            severity="HIGH",
        )
    return row
