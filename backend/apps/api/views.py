import hashlib
import secrets
from datetime import timedelta
from django.contrib.auth import authenticate
from django.core.exceptions import ValidationError, PermissionDenied
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.http import HttpResponse
from django.db.models import Q
from rest_framework import viewsets, serializers
from rest_framework.decorators import action, api_view, permission_classes, authentication_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.parsers import MultiPartParser, FormParser
from drf_spectacular.utils import extend_schema, inline_serializer
from apps.core import models as m
from apps.accounts.models import APIToken
from apps.accounts.permissions import require, allows, membership
from apps.accounts.security import consume_mfa, throttle, log_login
from apps.core.services import assets, scans, findings, incidents, phishing, reports, integrations
from apps.core.audit import record
from . import serializers as s


def org_context(request):
    org = getattr(request, "organization", None) or getattr(request._request, "organization", None)
    if not org or not membership(request.user, org):
        raise PermissionDenied("Select an active organization.")
    request.organization = org
    return org


class TenantReadViewSet(viewsets.ReadOnlyModelViewSet):
    resource = "asset"

    def get_queryset(self):
        if getattr(self, "swagger_fake_view", False):
            return super().get_queryset().none()
        org = org_context(self.request)
        require(self.request.user, org, self.resource + ".read")
        qs = super().get_queryset().filter(organization=org)
        return qs if qs.ordered else qs.order_by("-created_at", "id")

    def permission(self, action):
        require(self.request.user, org_context(self.request), action)


class AssetViewSet(TenantReadViewSet):
    queryset = m.Asset.objects.all()
    serializer_class = s.AssetSerializer
    resource = "asset"
    filterset_fields = ["state", "asset_type", "environment", "criticality"]
    search_fields = ["name", "hostname", "url", "ip"]

    def create(self, request):
        org = org_context(request)
        data = self.get_serializer(data=request.data)
        data.is_valid(raise_exception=True)
        asset = assets.create_asset(org, request.user, data.validated_data)
        return Response(self.get_serializer(asset).data, status=201)

    @action(detail=True, methods=["post"])
    def verify(self, request, pk=None):
        item = assets.verify_asset(
            self.get_object(),
            request.user,
            request.data.get("method", "DNS"),
            request.data.get("evidence", ""),
        )
        return Response(s.VerificationSerializer(item).data)

    @action(detail=True, methods=["post"])
    def authorize(self, request, pk=None):
        asset = self.get_object()
        item = assets.authorize_asset(
            asset,
            request.user,
            request.data.get("profiles", []),
            request.data.get("evidence", ""),
            request.data.get("days", 30),
            request.data.get("enhanced") is True,
        )
        return Response({"id": str(item.pk), "expires_at": item.expires_at})

    @action(detail=True, methods=["post"])
    def revoke(self, request, pk=None):
        assets.revoke_asset(self.get_object(), request.user)
        return Response({"state": "REVOKED"})


class ScanViewSet(TenantReadViewSet):
    queryset = m.ScanJob.objects.all()
    serializer_class = s.ScanSerializer
    resource = "scan"
    filterset_fields = ["state", "asset", "profile"]

    @extend_schema(request=s.ScanRequestSerializer, responses=s.ScanSerializer)
    def create(self, request):
        org = org_context(request)
        data = s.ScanRequestSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        asset = get_object_or_404(m.Asset, organization=org, pk=data.validated_data["asset"])
        profile = get_object_or_404(m.ScanProfile, pk=data.validated_data["profile"], enabled=True)
        item = scans.queue_scan(asset, profile, request.user, data.validated_data["confirmed"])
        return Response(self.get_serializer(item).data, status=202)

    @action(detail=True, methods=["post"])
    def cancel(self, request, pk=None):
        item = self.get_object()
        scans.cancel(item, request.user)
        return Response(self.get_serializer(item).data)


class ProfileViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = m.ScanProfile.objects.filter(enabled=True)
    serializer_class = s.ProfileSerializer

    def get_queryset(self):
        require(self.request.user, org_context(self.request), "scan.read")
        return super().get_queryset()


class FindingViewSet(TenantReadViewSet):
    queryset = m.Finding.objects.select_related("asset", "cve")
    serializer_class = s.FindingSerializer
    resource = "finding"
    filterset_fields = ["severity", "status", "asset", "source", "kev"]
    search_fields = ["title", "cve__cve_id", "asset__name"]

    @extend_schema(request=s.StatusRequestSerializer)
    @action(detail=True, methods=["post"], url_path="transition")
    def change_status(self, request, pk=None):
        item = self.get_object()
        data = s.StatusRequestSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        values = data.validated_data
        scan = (
            get_object_or_404(m.ScanJob, organization=item.organization, pk=values["verification_scan"])
            if values.get("verification_scan")
            else None
        )
        item = findings.change_finding(item, request.user, values["status"], values["note"], scan)
        return Response(self.get_serializer(item).data)

    @action(detail=True, methods=["post"])
    def accept_risk(self, request, pk=None):
        from django.utils.dateparse import parse_datetime

        expires = parse_datetime(str(request.data.get("expires_at", "")))
        if not expires or timezone.is_naive(expires):
            raise ValidationError("Provide an ISO 8601 expiry including a timezone.")
        item = findings.accept_risk(
            self.get_object(),
            request.user,
            request.data.get("reason", ""),
            request.data.get("controls", ""),
            expires,
        )
        return Response({"id": str(item.pk)})


class IncidentViewSet(TenantReadViewSet):
    queryset = m.Incident.objects.all()
    serializer_class = s.IncidentSerializer
    resource = "incident"
    filterset_fields = ["severity", "status"]
    search_fields = ["title"]

    def create(self, request):
        org = org_context(request)
        item = incidents.create_incident(
            org,
            request.user,
            request.data.get("title", ""),
            request.data.get("severity", "MEDIUM"),
            request.data.get("assets", []),
            request.data.get("findings", []),
        )
        return Response(self.get_serializer(item).data, status=201)

    @action(detail=True, methods=["post"])
    def transition(self, request, pk=None):
        item = incidents.update_incident(
            self.get_object(), request.user, request.data.get("status", ""), request.data.get("note", "")
        )
        return Response(self.get_serializer(item).data)


class EmailViewSet(TenantReadViewSet):
    queryset = m.EmailAnalysis.objects.all()
    serializer_class = s.EmailSerializer
    resource = "phishing"
    filterset_fields = ["classification", "state"]
    search_fields = ["subject", "sender_domain"]

    @action(detail=False, methods=["post"], parser_classes=[MultiPartParser, FormParser])
    def upload(self, request):
        org = org_context(request)
        if "file" not in request.FILES:
            raise ValidationError("Provide the .eml file field.")
        item = phishing.upload_email(org, request.user, request.FILES["file"])
        return Response(self.get_serializer(item).data, status=202)

    @action(detail=True, methods=["post"])
    def verdict(self, request, pk=None):
        item = self.get_object()
        self.permission("phishing.review")
        verdict = request.data.get("verdict")
        if verdict not in {"BENIGN", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE"}:
            raise ValidationError("Invalid verdict.")
        item.analyst_verdict = verdict
        item.analyst_notes = str(request.data.get("notes", ""))[:10000]
        item.reviewed_by = request.user
        item.save()
        record(item.organization, request.user, "phishing.verdict", item, {"verdict": verdict})
        return Response(self.get_serializer(item).data)


class CampaignViewSet(TenantReadViewSet):
    queryset = m.PhishingCampaign.objects.all()
    serializer_class = s.CampaignSerializer
    resource = "phishing"

    def create(self, request):
        org = org_context(request)
        asset = get_object_or_404(m.Asset, organization=org, pk=request.data.get("email_domain"))
        item = phishing.create_campaign(
            org, request.user, request.data.get("name", ""), asset, request.data.get("recipients", [])
        )
        return Response(self.get_serializer(item).data, status=201)

    @action(detail=True, methods=["post"])
    def approve(self, request, pk=None):
        phishing.approve_campaign(self.get_object(), request.user)
        return Response({"state": "APPROVED"})

    @action(detail=True, methods=["post"])
    def launch(self, request, pk=None):
        phishing.launch_campaign(self.get_object(), request.user)
        return Response({"state": "SENDING"})


class ReportViewSet(TenantReadViewSet):
    queryset = m.Report.objects.all()
    serializer_class = s.ReportSerializer
    resource = "report"

    def get_queryset(self):
        return (
            super()
            .get_queryset()
            .filter(kind__in=reports.allowed_kinds(org_context(self.request), self.request.user))
        )

    def create(self, request):
        item = reports.create_report(
            org_context(request), request.user, request.data.get("kind", "EXECUTIVE")
        )
        return Response(self.get_serializer(item).data, status=201)

    @action(detail=True, methods=["get"], url_path="download")
    def download(self, request, pk=None):
        item = self.get_object()
        reports.authorize_report(item, request.user)
        kind = request.query_params.get("export", "pdf")
        exporters = {
            "pdf": (reports.export_pdf, "application/pdf"),
            "csv": (reports.export_csv, "text/csv"),
            "xlsx": (
                reports.export_xlsx,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            ),
        }
        if kind not in exporters:
            raise ValidationError("Supported formats: pdf, csv, xlsx.")
        method, mime = exporters[kind]
        result = HttpResponse(method(item), content_type=mime)
        result["Content-Disposition"] = f'attachment; filename="Shield-{item.pk}.{kind}"'
        record(item.organization, request.user, "report.downloaded", item, {"format": kind})
        return result


class IntegrationViewSet(TenantReadViewSet):
    queryset = m.Integration.objects.all()
    serializer_class = s.IntegrationSerializer
    resource = "integration"

    def get_queryset(self):
        self.permission("integration.manage")
        return self.queryset.filter(organization=org_context(self.request))

    def create(self, request):
        item = integrations.save_integration(
            org_context(request),
            request.user,
            request.data.get("kind"),
            request.data.get("name", ""),
            request.data.get("endpoint", ""),
            request.data.get("credentials", {}),
            request.data.get("config", {}),
            request.data.get("enabled") is True,
        )
        return Response(self.get_serializer(item).data, status=201)

    @action(detail=True, methods=["post"])
    def health(self, request, pk=None):
        return Response(integrations.health(self.get_object(), request.user))

    @action(detail=True, methods=["post"])
    def approve(self, request, pk=None):
        integrations.approve_integration(self.get_object(), request.user)
        return Response({"approved": True})


class NotificationViewSet(TenantReadViewSet):
    queryset = m.Notification.objects.all()
    serializer_class = s.NotificationSerializer
    resource = "notification"

    def get_queryset(self):
        rows = super().get_queryset().filter(Q(user__isnull=True) | Q(user=self.request.user))
        if not allows(self.request.user, org_context(self.request), "finding.read") and not allows(
            self.request.user, org_context(self.request), "phishing.read"
        ):
            rows = rows.filter(user=self.request.user)
        return rows

    @action(detail=True, methods=["post"])
    def read(self, request, pk=None):
        item = self.get_object()
        item.read_at = timezone.now()
        item.save()
        return Response(self.get_serializer(item).data)


class EndpointViewSet(TenantReadViewSet):
    queryset = m.Endpoint.objects.all()
    serializer_class = s.EndpointSerializer
    resource = "endpoint"
    search_fields = ["name", "ip", "os"]
    filterset_fields = ["status"]


class EventViewSet(TenantReadViewSet):
    queryset = m.SecurityEventReference.objects.all()
    serializer_class = s.EventSerializer
    resource = "event"
    filterset_fields = ["severity", "source", "asset"]
    search_fields = ["title", "rule"]


class ComplianceViewSet(TenantReadViewSet):
    queryset = m.ComplianceAssessment.objects.select_related("control")
    serializer_class = s.ComplianceSerializer
    resource = "compliance"


class AuditViewSet(TenantReadViewSet):
    queryset = m.AuditLog.objects.all()
    serializer_class = s.AuditSerializer
    resource = "audit"
    search_fields = ["action", "object_id"]
    filterset_fields = ["action"]


class VerificationViewSet(TenantReadViewSet):
    queryset = m.AssetVerification.objects.all()
    serializer_class = s.VerificationSerializer
    resource = "asset"


class CVEViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = m.CVERecord.objects.all()
    serializer_class = s.CVESerializer
    search_fields = ["cve_id", "description"]
    filterset_fields = ["kev"]

    def get_queryset(self):
        require(self.request.user, org_context(self.request), "intelligence.read")
        return super().get_queryset()


@extend_schema(request=s.TokenRequestSerializer, responses={200: dict})
@api_view(["POST"])
@permission_classes([AllowAny])
@authentication_classes([])
def token(request):
    data = s.TokenRequestSerializer(data=request.data)
    data.is_valid(raise_exception=True)
    values = data.validated_data
    if not throttle("api:" + request.META.get("REMOTE_ADDR", "") + values["email"]) or not throttle(
        "api-user:" + values["email"]
    ):
        return Response({"detail": "Authentication attempt limit reached."}, status=429)
    user = authenticate(request, email=values["email"].lower(), password=values["password"])
    if not user or not user.mfa_enabled or not consume_mfa(user, values["code"]):
        log_login(request, user, values["email"], False)
        return Response({"detail": "Credentials or MFA code not accepted."}, status=401)
    member = get_object_or_404(
        m.OrganizationMembership, user=user, organization_id=values["organization"], active=True
    )
    raw = secrets.token_urlsafe(48)
    obj = APIToken.objects.create(
        user=user,
        organization=member.organization,
        digest=hashlib.sha256(raw.encode()).hexdigest(),
        expires_at=timezone.now() + timedelta(hours=1),
    )
    record(member.organization, user, "auth.api_token_issued", obj)
    return Response(
        {
            "access_token": raw,
            # Standard authentication scheme name, not a secret.
            "token_type": "Bearer",  # nosec B105
            "expires_at": obj.expires_at,
        }
    )


@extend_schema(
    responses=inline_serializer(
        "OrganizationMembership",
        fields={
            "id": serializers.UUIDField(),
            "name": serializers.CharField(),
            "role": serializers.CharField(),
        },
        many=True,
    )
)
@api_view(["GET"])
def organization_list(request):
    members = m.OrganizationMembership.objects.filter(user=request.user, active=True).select_related(
        "organization"
    )
    return Response(
        [{"id": str(x.organization_id), "name": x.organization.name, "role": x.role} for x in members]
    )


@extend_schema(
    responses=inline_serializer(
        "OrganizationUser",
        fields={
            "id": serializers.UUIDField(),
            "email": serializers.EmailField(),
            "role": serializers.CharField(),
            "mfa_enabled": serializers.BooleanField(),
        },
        many=True,
    )
)
@api_view(["GET"])
def users(request):
    org = org_context(request)
    require(request.user, org, "team.manage")
    return Response(
        [
            {"id": str(x.user_id), "email": x.user.email, "role": x.role, "mfa_enabled": x.user.mfa_enabled}
            for x in m.OrganizationMembership.objects.filter(organization=org, active=True).select_related(
                "user"
            )
        ]
    )


@extend_schema(
    responses=inline_serializer(
        "SecurityScore",
        fields={
            "score": serializers.CharField(allow_null=True),
            "coverage": serializers.CharField(),
            "explanation": serializers.JSONField(),
        },
    )
)
@api_view(["GET"])
def security_score(request):
    org = org_context(request)
    require(request.user, org, "dashboard.read")
    row = m.SecurityScoreSnapshot.objects.for_org(org).order_by("-created_at").first()
    return Response(
        {
            "score": str(row.score) if row and row.score is not None else None,
            "coverage": str(row.coverage) if row else "0",
            "explanation": row.explanation if row else {"reason": "No assessment evidence yet."},
        }
    )
