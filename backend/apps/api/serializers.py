from rest_framework import serializers
from apps.core import models as m
from apps.accounts.models import User


class TenantSerializer(serializers.ModelSerializer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        request = self.context.get("request")
        org = getattr(request, "organization", None)
        for field in self.fields.values():
            related = field.child_relation if isinstance(field, serializers.ManyRelatedField) else field
            queryset = getattr(related, "queryset", None)
            if queryset is not None:
                model = queryset.model
                if issubclass(model, m.TenantModel):
                    related.queryset = queryset.filter(organization=org)
                elif model == User:
                    related.queryset = queryset.filter(
                        memberships__organization=org, memberships__active=True
                    ).distinct()

    def validate(self, attrs):
        supplied = set(self.initial_data) if hasattr(self, "initial_data") else set()
        if supplied & {"organization", "organization_id", "id", "created_at", "updated_at"}:
            raise serializers.ValidationError("Ownership and identity fields are server-controlled.")
        forbidden = {name for name, field in self.fields.items() if field.read_only}
        if supplied & forbidden:
            raise serializers.ValidationError("Server-controlled fields cannot be modified.")
        return attrs


class AssetSerializer(TenantSerializer):
    class Meta:
        model = m.Asset
        fields = [
            "id",
            "name",
            "asset_type",
            "hostname",
            "url",
            "ip",
            "network_range",
            "environment",
            "criticality",
            "internet_facing",
            "state",
            "business_owner",
            "technical_owner",
            "tags",
            "notes",
            "last_seen",
            "last_scan",
        ]
        read_only_fields = ["id", "state", "last_seen", "last_scan"]


def read_serializer(name, model, fields):
    meta = type("Meta", (), {"model": model, "fields": fields, "read_only_fields": fields})
    return type(name, (TenantSerializer,), {"Meta": meta, "__module__": __name__})


ScanSerializer = read_serializer(
    "ScanSerializer",
    m.ScanJob,
    [
        "id",
        "asset",
        "profile",
        "state",
        "progress",
        "confirmed",
        "started_at",
        "finished_at",
        "error",
        "cancel_requested",
        "summary",
        "created_at",
    ],
)
FindingSerializer = read_serializer(
    "FindingSerializer",
    m.Finding,
    [
        "id",
        "asset",
        "title",
        "description",
        "source",
        "source_ids",
        "cve",
        "cwe",
        "component",
        "location",
        "cvss",
        "epss",
        "kev",
        "risk_score",
        "risk_explanation",
        "severity",
        "status",
        "evidence",
        "recommendation",
        "references",
        "assigned_to",
        "sla_deadline",
        "first_seen",
        "last_seen",
        "is_demo",
    ],
)
ProfileSerializer = read_serializer(
    "ProfileSerializer",
    m.ScanProfile,
    [
        "id",
        "slug",
        "name",
        "engine",
        "description",
        "max_rps",
        "max_concurrency",
        "timeout_seconds",
        "max_requests",
        "production_allowed",
        "authentication_allowed",
        "intrusiveness",
        "allowed_plugins",
        "enabled",
    ],
)
IncidentSerializer = read_serializer(
    "IncidentSerializer",
    m.Incident,
    [
        "id",
        "title",
        "severity",
        "status",
        "owner",
        "assets",
        "findings",
        "events",
        "detected_at",
        "acknowledged_at",
        "resolved_at",
        "containment_notes",
        "root_cause",
        "remediation",
        "lessons_learned",
    ],
)
EndpointSerializer = read_serializer(
    "EndpointSerializer",
    m.Endpoint,
    ["id", "asset", "name", "os", "ip", "status", "agent_version", "last_heartbeat", "inventory"],
)
EventSerializer = read_serializer(
    "EventSerializer",
    m.SecurityEventReference,
    [
        "id",
        "asset",
        "timestamp",
        "source",
        "category",
        "severity",
        "rule",
        "title",
        "description",
        "mitre",
        "raw_reference",
    ],
)
EmailSerializer = read_serializer(
    "EmailSerializer",
    m.EmailAnalysis,
    [
        "id",
        "subject",
        "sender",
        "sender_domain",
        "state",
        "classification",
        "risk",
        "analysis",
        "sha256",
        "analyst_verdict",
        "analyst_notes",
        "created_at",
    ],
)
CampaignSerializer = read_serializer(
    "CampaignSerializer",
    m.PhishingCampaign,
    ["id", "name", "email_domain", "state", "template", "launched_at"],
)
ComplianceSerializer = read_serializer(
    "ComplianceSerializer",
    m.ComplianceAssessment,
    ["id", "control", "state", "evidence", "assessed_by", "review_due"],
)
ReportSerializer = read_serializer(
    "ReportSerializer", m.Report, ["id", "title", "kind", "sha256", "created_at"]
)
NotificationSerializer = read_serializer(
    "NotificationSerializer", m.Notification, ["id", "title", "body", "severity", "read_at", "created_at"]
)
AuditSerializer = read_serializer(
    "AuditSerializer",
    m.AuditLog,
    ["id", "actor", "action", "object_type", "object_id", "metadata", "ip", "created_at"],
)
IntegrationSerializer = read_serializer(
    "IntegrationSerializer",
    m.Integration,
    ["id", "kind", "name", "endpoint", "enabled", "approved", "health", "last_checked", "last_error"],
)
CVESerializer = read_serializer(
    "CVESerializer",
    m.CVERecord,
    [
        "id",
        "cve_id",
        "description",
        "cvss",
        "vector",
        "cwe",
        "epss",
        "percentile",
        "kev",
        "references",
        "published",
        "modified",
    ],
)
VerificationSerializer = read_serializer(
    "VerificationSerializer",
    m.AssetVerification,
    ["id", "asset", "method", "successful", "evidence", "verified_by", "created_at"],
)


class ScanRequestSerializer(serializers.Serializer):
    asset = serializers.UUIDField()
    profile = serializers.UUIDField()
    confirmed = serializers.BooleanField(default=False)


class StatusRequestSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=m.FINDING_STATUSES)
    note = serializers.CharField(max_length=10000)
    verification_scan = serializers.UUIDField(required=False)


class TokenRequestSerializer(serializers.Serializer):
    email = serializers.EmailField()
    password = serializers.CharField(write_only=True)
    code = serializers.CharField(write_only=True)
    organization = serializers.UUIDField()
