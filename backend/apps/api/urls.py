from django.urls import path, include
from rest_framework.routers import DefaultRouter
from drf_spectacular.views import SpectacularAPIView
from . import views

router = DefaultRouter()
for name, view in [
    ("assets", views.AssetViewSet),
    ("asset-verifications", views.VerificationViewSet),
    ("scans", views.ScanViewSet),
    ("scan-profiles", views.ProfileViewSet),
    ("findings", views.FindingViewSet),
    ("incidents", views.IncidentViewSet),
    ("agents", views.EndpointViewSet),
    ("events", views.EventViewSet),
    ("phishing", views.EmailViewSet),
    ("email-analysis", views.EmailViewSet),
    ("awareness-campaigns", views.CampaignViewSet),
    ("compliance", views.ComplianceViewSet),
    ("reports", views.ReportViewSet),
    ("integrations", views.IntegrationViewSet),
    ("notifications", views.NotificationViewSet),
    ("audit", views.AuditViewSet),
    ("vulnerabilities", views.CVEViewSet),
]:
    router.register(name, view, basename=name)
urlpatterns = [
    path("auth/token/", views.token),
    path("organizations/", views.organization_list),
    path("users/", views.users),
    path("security-score/", views.security_score),
    path("schema/", SpectacularAPIView.as_view(), name="schema"),
    path("", include(router.urls)),
]
