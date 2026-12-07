from django.contrib.auth import logout
from django.shortcuts import redirect
from .models import DeviceSession
from apps.core.models import OrganizationMembership


class SecurityContextMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.organization = None
        request.membership = None
        if request.user.is_authenticated:
            if DeviceSession.objects.filter(
                session_key=request.session.session_key, revoked_at__isnull=False
            ).exists():
                logout(request)
                return redirect("login")
            members = OrganizationMembership.objects.filter(user=request.user, active=True).select_related(
                "organization"
            )
            wanted = request.session.get("organization_id")
            selected = members.filter(organization_id=wanted).first() if wanted else members.first()
            if selected:
                request.organization = selected.organization
                request.membership = selected
                if wanted != str(selected.organization_id):
                    request.session["organization_id"] = str(selected.organization_id)
            public = request.path.startswith(
                ("/accounts/", "/static/", "/api/", "/healthz", "/readyz", "/training/")
            )
            if not public:
                if not request.user.mfa_enabled or not request.session.get("mfa_verified"):
                    return redirect("mfa_setup" if not request.user.mfa_enabled else "mfa_verify")
                if not selected and request.path != "/onboarding/":
                    return redirect("onboarding")
        return self.get_response(request)
