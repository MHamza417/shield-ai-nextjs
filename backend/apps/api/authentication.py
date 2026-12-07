import hashlib
from django.utils import timezone
from rest_framework.authentication import BaseAuthentication, SessionAuthentication
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied
from apps.accounts.models import APIToken
from apps.core.models import OrganizationMembership
from drf_spectacular.extensions import OpenApiAuthenticationExtension


class MFASessionAuthentication(SessionAuthentication):
    def authenticate(self, request):
        result = super().authenticate(request)
        if result and (not result[0].mfa_enabled or not request.session.get("mfa_verified")):
            raise PermissionDenied("Complete MFA before accessing the API.")
        return result


class ExpiringTokenAuthentication(BaseAuthentication):
    def authenticate_header(self, request):
        return "Bearer"

    def authenticate(self, request):
        value = request.META.get("HTTP_AUTHORIZATION", "")
        if not value:
            return None
        if not value.startswith("Bearer "):
            raise AuthenticationFailed("Use an expiring Bearer token.")
        raw = value[7:]
        if not 30 <= len(raw) <= 200:
            raise AuthenticationFailed("Invalid token.")
        token = (
            APIToken.objects.select_related("user", "organization")
            .filter(
                digest=hashlib.sha256(raw.encode()).hexdigest(),
                revoked_at__isnull=True,
                expires_at__gt=timezone.now(),
            )
            .first()
        )
        if not token or not token.user.is_active or not token.user.mfa_enabled:
            raise AuthenticationFailed("Token is invalid, expired, or revoked.")
        member = OrganizationMembership.objects.filter(
            organization=token.organization, user=token.user, active=True
        ).first()
        if not member:
            raise AuthenticationFailed("Organization membership is inactive.")
        request.organization = token.organization
        request.membership = member
        return token.user, token


class TokenSchema(OpenApiAuthenticationExtension):
    target_class = "apps.api.authentication.ExpiringTokenAuthentication"
    name = "opaqueBearer"

    def get_security_definition(self, auto_schema):
        return {
            "type": "http",
            "scheme": "bearer",
            "description": "MFA-issued organization token; expires in one hour.",
        }


class SessionSchema(OpenApiAuthenticationExtension):
    target_class = "apps.api.authentication.MFASessionAuthentication"
    name = "mfaSession"

    def get_security_definition(self, auto_schema):
        return {
            "type": "apiKey",
            "in": "cookie",
            "name": "sessionid",
            "description": "Authenticated MFA session. Unsafe methods also require CSRF.",
        }
