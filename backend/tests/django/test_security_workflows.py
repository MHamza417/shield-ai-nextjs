import hashlib
import io
import json
from datetime import timedelta
from email.message import EmailMessage
from unittest.mock import patch
import pytest
import pyotp
from django.core import mail
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.utils import timezone
from apps.accounts.models import APIToken, DeviceSession
from apps.accounts.security import consume_mfa
from apps.core import models as m
from apps.core.crypto import encrypt, decrypt
from apps.core.services import assets, scans, findings, reports, phishing, webhooks
from shield_domain.workflow import PolicyError
from shield_domain.signing import signed_headers

pytestmark = pytest.mark.django_db


def member(estate, role):
    row = m.OrganizationMembership.objects.get(user=estate["user"], organization=estate["org"])
    row.role = role
    row.save()
    return row


def job(estate, **kwargs):
    return m.ScanJob.objects.create(
        organization=estate["org"],
        asset=estate["asset"],
        profile=estate["profile"],
        authorization=estate["auth"],
        requested_by=estate["user"],
        **kwargs,
    )


@pytest.mark.parametrize(
    "route",
    [
        "/",
        "/assets/",
        "/assets/new/",
        "/findings/",
        "/scans/",
        "/scans/new/",
        "/incidents/",
        "/incidents/new/",
        "/phishing/",
        "/report-phishing/",
        "/phishing/campaigns/new/",
        "/reports/",
        "/integrations/",
        "/integrations/new/",
        "/team/",
        "/settings/",
        "/compliance/",
        "/copilot/",
        "/soc/",
        "/endpoints/",
        "/web-security/",
        "/audit/",
        "/search/?q=Acme",
        "/notifications/",
        "/accounts/sessions/",
        "/accounts/password/change/",
        "/onboarding/",
    ],
)
def test_real_dashboard_pages_render(authed, route):
    response = authed.get(route)
    assert response.status_code == 200, (route, response.status_code)
    assert b"DPO Shield" in response.content
    assert "script-src 'self'" in response["Content-Security-Policy"]


def test_detail_pages_render_and_escape_evidence(authed, estate, finding):
    incident = m.Incident.objects.create(organization=estate["org"], title="Investigate")
    finding.evidence = '<script>alert("x")</script>'
    finding.save()
    for route in [f"/assets/{estate['asset'].pk}/", f"/findings/{finding.pk}/", f"/incidents/{incident.pk}/"]:
        response = authed.get(route)
        assert response.status_code == 200
    response = authed.get(f"/findings/{finding.pk}/")
    assert response["Content-Type"].startswith("application/json")
    assert response.json()["data"]["finding"]["evidence"] == finding.evidence


@pytest.mark.parametrize(
    "path",
    ["/assets/", "/api/v1/assets/", "/findings/", "/api/v1/findings/", "/reports/", "/api/v1/reports/"],
)
def test_all_object_reads_are_tenant_scoped(authed, estate, path):
    if "findings" in path:
        obj = m.Finding.objects.create(
            organization=estate["other"],
            asset=estate["foreign"],
            fingerprint="b" * 64,
            title="CONFIDENTIAL OTHER FINDING",
            source="BUILTIN",
        )
    elif "reports" in path:
        obj = m.Report.objects.create(
            organization=estate["other"], title="CONFIDENTIAL OTHER REPORT", kind="EXECUTIVE"
        )
    else:
        obj = estate["foreign"]
    suffix = f"{obj.pk}/" + ("pdf/" if path == "/reports/" else "")
    assert authed.get(path + suffix).status_code == 404
    assert b"CONFIDENTIAL OTHER" not in authed.get(path).content


def test_asset_creation_cannot_set_tenant_or_authorization_state(authed, estate):
    for extra in [{"organization": str(estate["other"].pk)}, {"state": "SCAN_AUTHORIZED"}]:
        response = authed.post(
            "/api/v1/assets/",
            data={"name": "Bad ownership", "url": "https://example.com", **extra},
            content_type="application/json",
        )
        assert response.status_code == 400
    assert not m.Asset.objects.filter(name="Bad ownership").exists()


def test_owner_can_register_but_new_asset_remains_unverified(authed, estate):
    response = authed.post(
        "/api/v1/assets/",
        data={"name": "New app", "url": "https://new.example"},
        content_type="application/json",
    )
    assert response.status_code == 201, response.content
    row = m.Asset.objects.get(pk=response.json()["id"])
    assert row.organization == estate["org"] and row.state == "UNVERIFIED"


@pytest.mark.parametrize("role", ["STANDARD_USER", "SOC_ANALYST", "AUDITOR", "AWARENESS_MANAGER"])
def test_roles_cannot_authorize_or_scan_without_permission(authed, estate, role):
    member(estate, role)
    with pytest.raises(PermissionDenied):
        assets.authorize_asset(
            estate["asset"], estate["user"], ["passive"], "Documented explicit authorization"
        )
    with pytest.raises(PermissionDenied):
        scans.queue_scan(estate["asset"], estate["profile"], estate["user"])


def test_owner_cannot_claim_manual_or_enhanced_scope(estate):
    with pytest.raises(PermissionDenied):
        assets.verify_asset(
            estate["asset"], estate["user"], "MANUAL", "Approved by someone who is not platform admin"
        )
    with pytest.raises(PermissionDenied):
        assets.authorize_asset(
            estate["asset"], estate["user"], ["passive"], "Explicit network ownership", enhanced=True
        )


def test_dns_verification_checks_exact_token(estate):
    a = estate["asset"]
    a.state = "UNVERIFIED"
    a.save()
    answer = type("TXT", (), {"strings": [("dpo-shield-verification=" + a.verification_token).encode()]})()
    with patch("apps.core.services.assets.dns.resolver.resolve", return_value=[answer]):
        assert assets.verify_asset(a, estate["user"], "DNS").successful
    a.refresh_from_db()
    assert a.state == "VERIFIED"


def test_revocation_between_queue_and_execution_blocks_network(estate):
    j = job(estate)
    assets.revoke_asset(estate["asset"], estate["user"])
    with patch("apps.core.services.scans.rpc") as rpc:
        scans.execute(j.pk)
        rpc.assert_not_called()
    j.refresh_from_db()
    assert j.state == "CANCELLED"


def test_kill_switch_blocks_scan_queue(estate):
    m.PlatformPolicy.objects.filter(pk=1).update(scan_paused=True)
    with pytest.raises(PolicyError):
        scans.queue_scan(estate["asset"], estate["profile"], estate["user"])


def test_expired_grant_rejects_queued_job(estate):
    j = job(estate)
    m.AssetAuthorization.objects.filter(pk=estate["auth"].pk).update(
        expires_at=timezone.now() - timedelta(seconds=1)
    )
    with patch("apps.core.services.scans.rpc") as rpc:
        scans.execute(j.pk)
        rpc.assert_not_called()
    j.refresh_from_db()
    assert j.state == "REJECTED"


def test_normalization_is_idempotent_and_reopens_later_detection(estate):
    j = job(estate)
    data = {
        "issue_key": "header:csp",
        "title": "Missing CSP",
        "cvss": 5,
        "evidence": "CSP absent",
        "recommendation": "Set CSP",
    }
    first = findings.import_finding(j, data)
    second = findings.import_finding(j, data)
    assert first.pk == second.pk and second.detections == 1
    first.status = "VERIFIED_FIXED"
    first.save()
    third = findings.import_finding(job(estate), data)
    assert third.pk == first.pk and third.status == "REOPENED" and third.detections == 2


def test_verification_requires_matching_fresh_completed_profile(estate, finding):
    first = job(estate, state="COMPLETED", started_at=timezone.now() - timedelta(days=2))
    finding.last_scan = first
    finding.status = "VERIFICATION_PENDING"
    finding.save()
    later = job(estate, state="COMPLETED", started_at=timezone.now() + timedelta(seconds=1))
    changed = findings.change_finding(
        finding, estate["user"], "VERIFIED_FIXED", "Fresh scan has no recurrence", later
    )
    assert changed.status == "VERIFIED_FIXED"


def test_risk_acceptance_must_expire_and_records_approver(estate, finding):
    finding.status = "TRIAGED"
    finding.save()
    with pytest.raises(ValidationError):
        findings.accept_risk(
            finding,
            estate["user"],
            "Business reason",
            "Compensating controls",
            timezone.now() - timedelta(days=1),
        )
    result = findings.accept_risk(
        finding, estate["user"], "Business reason", "Network containment", timezone.now() + timedelta(days=10)
    )
    assert result.approver == estate["user"] and result.owner == estate["user"]


def test_report_privileges_do_not_bypass_module_access(authed, estate, finding):
    executive = reports.create_report(estate["org"], estate["user"], "EXECUTIVE")
    member(estate, "AWARENESS_MANAGER")
    with pytest.raises(PermissionDenied):
        reports.create_report(estate["org"], estate["user"], "EXECUTIVE")
    safe = reports.create_report(estate["org"], estate["user"], "PHISHING")
    assert safe.snapshot["findings"] == [] and safe.snapshot["scope"] == []
    assert authed.get(f"/reports/{executive.pk}/pdf/").status_code == 403
    assert authed.get(f"/api/v1/reports/{executive.pk}/download/").status_code == 404


def test_pdf_csv_and_excel_are_real_exports_and_escape_formulas(estate, finding):
    finding.title = '=HYPERLINK("https://example.com","x")'
    finding.save()
    report = reports.create_report(estate["org"], estate["user"], "TECHNICAL")
    assert reports.export_pdf(report).startswith(b"%PDF-")
    csv = reports.export_csv(report).decode("utf-8-sig")
    assert "'=HYPERLINK" in csv
    from openpyxl import load_workbook

    wb = load_workbook(io.BytesIO(reports.export_xlsx(report)))
    assert wb.active["C2"].data_type == "s"
    assert len(report.sha256) == 64


def test_mfa_totp_replay_and_recovery_are_one_use(estate):
    user = estate["user"]
    code = pyotp.TOTP(estate["secret"]).now()
    assert consume_mfa(user, code)
    assert not consume_mfa(user, code)
    from django.contrib.auth.hashers import make_password

    user.recovery_hashes = [make_password("recovery-fixture")]
    user.save()
    assert consume_mfa(user, "recovery-fixture")
    assert not consume_mfa(user, "recovery-fixture")


def test_password_login_requires_second_factor_before_workspace(client, estate):
    response = client.post(
        "/accounts/login/", {"email": estate["user"].email, "password": "Unique-test-password-2026!"}
    )
    assert response.status_code == 302 and response.url == "/accounts/mfa/"
    assert client.get("/assets/").status_code == 302
    response = client.post("/accounts/mfa/", {"code": pyotp.TOTP(estate["secret"]).now()})
    assert response.status_code == 302 and client.get("/assets/").status_code == 200
    assert DeviceSession.objects.filter(user=estate["user"]).exists()


def test_new_account_must_enroll_mfa(client, estate):
    user = estate["user"]
    user.mfa_enabled = False
    user.save()
    response = client.post(
        "/accounts/login/", {"email": user.email, "password": "Unique-test-password-2026!"}
    )
    assert response.url == "/accounts/mfa/setup/"
    assert client.get("/api/v1/assets/").status_code == 403
    client.get("/accounts/mfa/setup/")
    secret = decrypt(client.session["pending_totp"])["secret"]
    response = client.post("/accounts/mfa/setup/", {"code": pyotp.TOTP(secret).now()})
    assert response.status_code == 200 and response.json()["screen"] == "recovery"
    user.refresh_from_db()
    assert user.mfa_enabled and len(user.recovery_hashes) == 8


def test_reset_does_not_disclose_account_existence(client, estate):
    for email in [estate["user"].email, "not-present@example.com"]:
        assert client.post("/accounts/password/reset/", {"email": email}).status_code == 302
    assert len(mail.outbox) == 1 and "/accounts/password/reset/" in mail.outbox[0].body


def test_revoked_device_loses_access(authed, estate):
    DeviceSession.objects.create(
        user=estate["user"], session_key=authed.session.session_key, revoked_at=timezone.now()
    )
    assert authed.get("/assets/").status_code == 302


def test_api_token_is_scoped_expiring_hashed_and_revocable(client, estate):
    raw = "unique-token-fixture-" + "x" * 40
    token = APIToken.objects.create(
        user=estate["user"],
        organization=estate["org"],
        digest=hashlib.sha256(raw.encode()).hexdigest(),
        expires_at=timezone.now() + timedelta(minutes=5),
    )
    client.defaults["HTTP_AUTHORIZATION"] = "Bearer " + raw
    assert client.get("/api/v1/assets/").status_code == 200
    assert client.get(f"/api/v1/assets/{estate['foreign'].pk}/").status_code == 404
    token.expires_at = timezone.now() - timedelta(seconds=1)
    token.save()
    assert client.get("/api/v1/assets/").status_code == 401


def test_membership_revocation_invalidates_token(client, estate):
    raw = "z" * 64
    APIToken.objects.create(
        user=estate["user"],
        organization=estate["org"],
        digest=hashlib.sha256(raw.encode()).hexdigest(),
        expires_at=timezone.now() + timedelta(minutes=5),
    )
    member(estate, "OWNER").delete()
    client.defaults["HTTP_AUTHORIZATION"] = "Bearer " + raw
    assert client.get("/api/v1/assets/").status_code == 401


def test_csrf_is_required_for_session_mutations(estate):
    client = Client(enforce_csrf_checks=True)
    client.force_login(estate["user"])
    session = client.session
    session["mfa_verified"] = True
    session.save()
    assert client.post("/assets/new/", {"name": "Forbidden"}).status_code == 403
    assert client.post("/accounts/logout/").status_code == 403


def test_quarantined_upload_has_no_public_path(estate):
    msg = EmailMessage()
    msg["From"] = "sender@example.com"
    msg["Subject"] = "Test attachment"
    msg.set_content("Fixture")
    msg.add_attachment(
        b"harmless fixture", maintype="application", subtype="octet-stream", filename="../../proof.txt"
    )
    with patch("apps.core.tasks.analyze_email_task.delay"):
        item = phishing.upload_email(
            estate["org"], estate["user"], SimpleUploadedFile("test.eml", msg.as_bytes())
        )
    result = phishing.analyze_record(item.pk)
    attachment = result.attachments.get()
    assert result.state == "COMPLETED" and attachment.filename == "proof.txt"
    assert (
        ".." not in attachment.storage_path
        and phishing.read_private(attachment.storage_path).read_bytes() == b"harmless fixture"
    )
    with pytest.raises(ValidationError):
        phishing.read_private("../../.env")


def test_forged_upload_extension_rejected(estate):
    with pytest.raises(ValidationError):
        phishing.upload_email(
            estate["org"], estate["user"], SimpleUploadedFile("payload.exe", b"From: x\nSubject: a\n\nhi")
        )


def test_webhook_signature_replay_and_tenant_assignment(estate):
    key = "fixture-key-" * 6
    hook = m.Webhook.objects.create(
        organization=estate["org"], name="Agent", enabled=True, secret_ciphertext=encrypt({"secret": key})
    )
    payload = {
        "agent_id": "a",
        "tool": "crm",
        "action": "read",
        "target_service": "crm",
        "records_accessed": 2000,
        "success": True,
    }
    body = json.dumps(payload).encode()
    headers = signed_headers(key, body)
    row = webhooks.receive(hook, headers, body, payload)
    assert row.organization == estate["org"] and row.risk == "HIGH"
    with pytest.raises(ValidationError):
        webhooks.receive(hook, headers, body, payload)
    tampered = dict(payload, organization=str(estate["other"].pk))
    body = json.dumps(tampered).encode()
    with pytest.raises(ValidationError):
        webhooks.receive(hook, signed_headers(key, body), body, tampered)


def test_standard_user_cannot_read_org_security_notifications(authed, estate):
    member(estate, "STANDARD_USER")
    m.Notification.objects.create(organization=estate["org"], title="Restricted incident detail")
    response = authed.get("/api/v1/notifications/")
    assert response.status_code == 200 and response.json()["count"] == 0
    assert b"Restricted incident detail" not in authed.get("/notifications/").content


def test_plaintext_integration_secret_not_persisted(estate):
    from apps.core.services.integrations import save_integration

    item = save_integration(
        estate["org"],
        estate["user"],
        "ZAP",
        "ZAP",
        "http://zaproxy:8080",
        {"api_key": "sensitive-key"},
        {},
        False,
    )
    assert "sensitive-key" not in item.ciphertext and decrypt(item.ciphertext)["api_key"] == "sensitive-key"
    assert not item.approved
