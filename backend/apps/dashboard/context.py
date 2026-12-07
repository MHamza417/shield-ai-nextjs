from django.db.models import Q
from apps.accounts.permissions import ROLE_PERMISSIONS
from apps.core.models import OrganizationMembership, Notification

NAV = [
    ("overview", "Overview", "layout-dashboard", "dashboard.read"),
    ("assets", "Asset inventory", "boxes", "asset.read"),
    ("findings", "Vulnerabilities", "shield-alert", "finding.read"),
    ("soc", "Security operations", "radar", "event.read"),
    ("endpoints", "Endpoints", "monitor", "endpoint.read"),
    ("web-security", "Web security", "globe", "asset.read"),
    ("phishing", "Phishing defense", "mail-warning", "phishing.read"),
    ("scans", "Assessments", "scan-line", "scan.read"),
    ("incidents", "Incidents", "siren", "incident.read"),
    ("compliance", "Compliance", "list-checks", "compliance.read"),
    ("reports", "Reports", "file-chart-column", "report.read"),
    ("copilot", "AI copilot", "sparkles", "ai.use"),
    ("integrations", "Integrations", "plug", "integration.manage"),
    ("team", "Team & access", "users", "team.manage"),
    ("settings", "Settings", "settings-2", "settings.manage"),
    ("audit", "Audit trail", "history", "audit.read"),
]


def shell(request):
    org = getattr(request, "organization", None)
    if not request.user.is_authenticated:
        return {}
    member = getattr(request, "membership", None)
    permissions = set(ROLE_PERMISSIONS.get(member.role, set())) if member else set()
    if member:
        permissions.update(p.codename.replace("_", ".", 1) for p in member.permission_overrides.all())
    def permitted(permission):
        return bool(member) and (request.user.is_superuser or permission in permissions)
    nav = [
        {
            "url": "/" if slug == "overview" else f"/{slug}/",
            "label": label,
            "icon": icon,
            "active": request.path == "/" if slug == "overview" else request.path.startswith(f"/{slug}/"),
        }
        for slug, label, icon, permission in NAV
        if permitted(permission)
    ]
    if permitted("phishing.write") and not permitted("phishing.read"):
        nav.append(
            {"url": "/report-phishing/", "label": "Report phishing", "icon": "mail-warning", "active": True}
        )
    return {
        "nav": nav,
        "organization": org,
        "membership": getattr(request, "membership", None),
        "organizations": OrganizationMembership.objects.filter(user=request.user, active=True).select_related(
            "organization"
        ),
        "unread_count": Notification.objects.filter(
            Q(user=request.user) | Q(user__isnull=True)
            if permitted("finding.read") or permitted("phishing.read")
            else Q(user=request.user),
            organization=org,
            read_at__isnull=True,
        ).count()
        if org
        else 0,
        "is_platform_admin": request.user.is_superuser,
    }
