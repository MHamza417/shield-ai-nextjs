from functools import partial
from django.urls import path, include
from apps.accounts import password_api as auth_views
from apps.accounts import views as accounts
from apps.dashboard import views as ui

from apps.dashboard.options import options

urlpatterns = [
    path("options/", options),
    path("healthz", ui.healthz),
    path("readyz", ui.readyz),
    path("accounts/login/", accounts.login_view, name="login"),
    path("accounts/logout/", accounts.logout_view, name="logout"),
    path("accounts/mfa/", accounts.mfa_verify, name="mfa_verify"),
    path("accounts/mfa/setup/", accounts.mfa_setup, name="mfa_setup"),
    path("accounts/recovery/rotate/", accounts.rotate_recovery, name="rotate_recovery"),
    path("accounts/sessions/", accounts.sessions, name="sessions"),
    path("accounts/switch/", accounts.switch_org, name="switch_org"),
    path(
        "accounts/password/reset/",
        auth_views.PasswordResetView.as_view(
            template_name="registration/password_form.html",
            email_template_name="registration/password_reset_email.txt",
        ),
        name="password_reset",
    ),
    path(
        "accounts/password/reset/done/",
        auth_views.PasswordResetDoneView.as_view(template_name="registration/password_done.html"),
        name="password_reset_done",
    ),
    path(
        "accounts/password/reset/<uidb64>/<token>/",
        auth_views.PasswordResetConfirmView.as_view(template_name="registration/password_form.html"),
        name="password_reset_confirm",
    ),
    path(
        "accounts/password/reset/complete/",
        auth_views.PasswordResetCompleteView.as_view(template_name="registration/password_done.html"),
        name="password_reset_complete",
    ),
    path(
        "accounts/password/change/",
        auth_views.PasswordChangeView.as_view(template_name="registration/password_form.html"),
        name="password_change",
    ),
    path(
        "accounts/password/change/done/",
        auth_views.PasswordChangeDoneView.as_view(template_name="registration/password_done.html"),
        name="password_change_done",
    ),
    path("onboarding/", ui.onboarding, name="onboarding"),
    path("", ui.overview, name="overview"),
    path("assets/", ui.assets, name="assets"),
    path("assets/new/", ui.asset_add, name="asset_add"),
    path("assets/<uuid:pk>/", ui.asset_detail, name="asset_detail"),
    path("findings/", ui.findings, name="findings"),
    path("findings/<uuid:pk>/", ui.finding_detail, name="finding_detail"),
    path("scans/", ui.scans, name="scans"),
    path("scans/new/", ui.scan_add, name="scan_add"),
    path("scans/<uuid:pk>/cancel/", ui.scan_cancel, name="scan_cancel"),
    path("incidents/", ui.incidents, name="incidents"),
    path("incidents/new/", ui.incident_add, name="incident_add"),
    path("incidents/<uuid:pk>/", ui.incident_detail, name="incident_detail"),
    path("phishing/", ui.phishing, name="phishing"),
    path("report-phishing/", ui.report_phishing, name="report_phishing"),
    path("phishing/email/<uuid:pk>/", ui.email_detail, name="email_detail"),
    path("phishing/attachments/<uuid:pk>/", ui.attachment_download, name="attachment_download"),
    path("phishing/campaigns/new/", ui.campaign_add, name="campaign_add"),
    path("phishing/campaigns/<uuid:pk>/", ui.campaign_detail, name="campaign_detail"),
    path("training/<str:token>/", ui.training, name="training"),
    path("soc/", ui.soc, name="soc"),
    path("endpoints/", ui.endpoints, name="endpoints"),
    path("endpoints/<uuid:pk>/", ui.endpoint_detail, name="endpoint_detail"),
    path("web-security/", ui.web_security, name="web_security"),
    path("compliance/", ui.compliance, name="compliance"),
    path("reports/", ui.reports, name="reports"),
    path("reports/<uuid:pk>/<str:extension>/", ui.report_download, name="report_download"),
    path("copilot/", ui.copilot, name="copilot"),
    path("integrations/", ui.integrations, name="integrations"),
    path("integrations/new/", ui.integration_add, name="integration_add"),
    path("integrations/<uuid:pk>/action/", ui.integration_action, name="integration_action"),
    path("team/", ui.team, name="team"),
    path("settings/", ui.settings_page, name="settings_page"),
    path("audit/", ui.audit, name="audit"),
    path("search/", ui.search, name="search"),
    path("notifications/", ui.notifications, name="notifications"),
    path("hooks/<uuid:pk>/", ui.incoming_webhook),
    path("api/v1/", include("apps.api.urls")),
]
handler400 = partial(ui.error_page, status=400)
handler403 = partial(ui.error_page, status=403)
handler404 = partial(ui.error_page, status=404)
handler500 = partial(ui.error_page, status=500)
