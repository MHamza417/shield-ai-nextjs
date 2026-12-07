from django.core.exceptions import PermissionDenied
from apps.core.models import OrganizationMembership

READ = {
    "dashboard.read",
    "asset.read",
    "finding.read",
    "scan.read",
    "incident.read",
    "endpoint.read",
    "event.read",
    "phishing.read",
    "compliance.read",
    "report.read",
    "intelligence.read",
    "audit.read",
    "notification.read",
}
ROLE_PERMISSIONS = {
    "OWNER": READ
    | {
        "asset.write",
        "asset.authorize",
        "scan.run",
        "finding.write",
        "finding.approve",
        "incident.write",
        "phishing.write",
        "phishing.review",
        "awareness.manage",
        "awareness.approve",
        "integration.manage",
        "team.manage",
        "settings.manage",
        "compliance.write",
        "report.create",
        "ai.use",
        "telemetry.write",
        "monitor.manage",
        "schedule.manage",
        "webhook.manage",
    },
    "SECURITY_ADMIN": READ
    | {
        "asset.write",
        "asset.authorize",
        "scan.run",
        "finding.write",
        "finding.approve",
        "incident.write",
        "phishing.write",
        "phishing.review",
        "awareness.manage",
        "awareness.approve",
        "integration.manage",
        "team.manage",
        "settings.manage",
        "compliance.write",
        "report.create",
        "ai.use",
        "telemetry.write",
        "monitor.manage",
        "schedule.manage",
        "webhook.manage",
    },
    "SOC_ANALYST": READ
    | {"finding.write", "incident.write", "phishing.write", "phishing.review", "report.create", "ai.use"},
    "VULNERABILITY_MANAGER": READ
    | {"scan.run", "finding.write", "report.create", "ai.use", "schedule.manage"},
    "IT_ADMIN": READ | {"asset.write", "scan.run", "finding.write", "monitor.manage"},
    "COMPLIANCE_MANAGER": {
        "dashboard.read",
        "asset.read",
        "finding.read",
        "compliance.read",
        "compliance.write",
        "report.read",
        "report.create",
        "audit.read",
        "notification.read",
    },
    "AWARENESS_MANAGER": {
        "dashboard.read",
        "phishing.read",
        "phishing.write",
        "phishing.review",
        "awareness.manage",
        "report.read",
        "report.create",
        "notification.read",
    },
    "AUDITOR": READ,
    "STANDARD_USER": {"phishing.write", "notification.read"},
    "PLATFORM_OPERATIONS": READ
    | {"finding.write", "incident.write", "phishing.review", "scan.run", "report.create"},
}


def membership(user, org):
    if not user or not user.is_authenticated or not org:
        return None
    return OrganizationMembership.objects.filter(user=user, organization=org, active=True).first()


def allows(user, org, permission):
    member = membership(user, org)
    if not member:
        return False
    if user.is_superuser:
        return True
    if permission in ROLE_PERMISSIONS.get(member.role, set()):
        return True
    # Extra permissions belong to the membership, never to an unscoped global role.
    return member.permission_overrides.filter(
        content_type__app_label="core", codename=permission.replace(".", "_")
    ).exists()


def require(user, org, permission):
    if not allows(user, org, permission):
        raise PermissionDenied("Your organization role does not permit this action.")
