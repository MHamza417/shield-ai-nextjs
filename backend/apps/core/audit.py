from .models import AuditLog
from shield_domain.redaction import redact


def record(organization, actor, action, obj=None, metadata=None, request=None):
    return AuditLog.objects.create(
        organization=organization,
        actor=actor if actor and actor.is_authenticated else None,
        action=action,
        object_type=type(obj).__name__ if obj else "Organization",
        object_id=str(obj.pk) if obj else str(organization.pk),
        metadata=redact(metadata or {}),
        ip=request.META.get("REMOTE_ADDR") if request else None,
        user_agent=request.META.get("HTTP_USER_AGENT", "")[:300] if request else "",
    )
