import hashlib
import json
import threading
from datetime import timedelta, datetime, timezone as dt_timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
import httpx
import pytest
from django.utils import timezone
from django.core.exceptions import ValidationError
from django.core.management import call_command
from apps.core import models as m
from apps.core.services import scans, operations, phishing
from apps.accounts.models import APIToken
from integrations.gateway_server import Handler, ReplayGuard
from integrations.lab_proxy import Budget
from integrations.zap import ZapConnector
from integrations.base import ConnectorError, ServiceHTTP
from shield_domain.signing import signed_headers


@pytest.mark.django_db(transaction=True)
@pytest.mark.integration
def test_real_signed_gateway_loopback_assessment(estate, settings, monkeypatch, tmp_path):
    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            raw = b"<html><body>Permissioned local test fixture</body></html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            pass

    target = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    gateway = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    gateway.replay = ReplayGuard(str(tmp_path / "nonces.sqlite3"))
    gateway.capacity = threading.BoundedSemaphore(2)
    for server in (target, gateway):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("GATEWAY_SIGNING_KEY", settings.GATEWAY_SIGNING_KEY)
    monkeypatch.setenv("SHIELD_INTERNAL_TARGETS", f"127.0.0.1:{target.server_port}")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    settings.GATEWAY_URL = f"http://127.0.0.1:{gateway.server_port}"
    asset = estate["asset"]
    asset.url = f"http://127.0.0.1:{target.server_port}/"
    asset.hostname = "127.0.0.1"
    asset.save()
    auth = estate["auth"]
    auth.scope = asset.url
    auth.save()
    try:
        # Eager Celery executes the real signed HTTP request after commit.
        item = scans.queue_scan(asset, estate["profile"], estate["user"])
        item.refresh_from_db()
        assert item.state == "COMPLETED" and item.progress == 100
        assert m.ScannerResult.objects.get(scan=item).normalized_count >= 4
        assert m.Finding.objects.for_org(estate["org"]).filter(is_demo=False, source="BUILTIN").exists()
        assert m.SecurityScoreSnapshot.objects.for_org(estate["org"]).latest("created_at").coverage == 100
        body = json.dumps({"operation": "ping"}).encode()
        headers = signed_headers(settings.GATEWAY_SIGNING_KEY, body)
        with httpx.Client(trust_env=False) as client:
            assert (
                client.post(settings.GATEWAY_URL + "/rpc", content=body, headers=headers).status_code == 200
            )
            assert (
                client.post(settings.GATEWAY_URL + "/rpc", content=body, headers=headers).status_code == 403
            )
            assert client.post(settings.GATEWAY_URL + "/rpc", content=body).status_code == 403
    finally:
        for server in (target, gateway):
            server.shutdown()
            server.server_close()


def test_lab_proxy_target_budget_and_path_boundaries():
    budget = Budget()
    data = {
        "target": "http://lab-proxy:3000/approved",
        "job_id": "job1",
        "expires_at": (datetime.now(dt_timezone.utc) + timedelta(minutes=5)).isoformat(),
        "max_requests": 1,
        "max_rps": 1,
        "active": False,
    }
    budget.configure(data)
    assert not budget.authorize(3000, "http://metadata.google.internal/", "GET")
    assert not budget.authorize(3000, "/other", "GET")
    assert not budget.authorize(3000, "/approved", "POST")
    assert budget.authorize(3000, "/approved", "GET")
    assert not budget.authorize(3000, "/approved", "GET")
    # Gateway retries cannot replenish an existing assessment budget.
    budget.configure(data)
    assert not budget.authorize(3000, "/approved", "GET")
    assert budget.stats("job1")["requests"] == 1
    assert budget.stats("job1", release=True)["blocked"] >= 4
    assert not budget.authorize(3000, "/approved", "GET")


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/admin",
        "http://lab-proxy:8091",
        "https://lab-proxy:3000",
        "http://lab-proxy:3000/?token=secret",
    ],
)
def test_lab_proxy_cannot_be_retargeted(url):
    with pytest.raises(ValueError):
        Budget().configure(
            {
                "target": url,
                "job_id": "x",
                "expires_at": (datetime.now(dt_timezone.utc) + timedelta(minutes=1)).isoformat(),
                "max_requests": 1,
                "max_rps": 1,
            }
        )


def test_connector_rejects_unapproved_management_origin():
    with pytest.raises(ConnectorError):
        ServiceHTTP("http://169.254.169.254", allowed_origins=["https://api.example"])


def test_zap_result_filter_excludes_other_origin_and_path():
    connector = ZapConnector(
        {"enabled": True, "active_target": "https://example.com/app"}, {"api_key": "fixture"}
    )
    rows = [
        {"alert": "Allowed", "url": "https://example.com/app/a", "pluginId": "1", "riskcode": "2"},
        {"alert": "Other app", "url": "https://example.com/application", "pluginId": "1"},
        {"alert": "Other tenant", "url": "https://other.example/app", "pluginId": "1"},
    ]
    assert [r["title"] for r in connector.normalize_findings(rows)] == ["Allowed"]


@pytest.mark.django_db
def test_last_owner_cannot_be_removed_and_tokens_revoke(estate):
    owner = m.OrganizationMembership.objects.get(user=estate["user"], organization=estate["org"])
    with pytest.raises(ValidationError):
        operations.change_membership(estate["org"], estate["user"], owner, "AUDITOR", False)
    from apps.accounts.models import User

    colleague = User.objects.create_user("colleague@example.com", "Unique-colleague-password-2026!")
    row = m.OrganizationMembership.objects.create(
        organization=estate["org"], user=colleague, role="SOC_ANALYST"
    )
    token = APIToken.objects.create(
        user=colleague,
        organization=estate["org"],
        digest=hashlib.sha256(b"colleague").hexdigest(),
        expires_at=timezone.now() + timedelta(hours=1),
    )
    operations.change_membership(estate["org"], estate["user"], row, "SOC_ANALYST", False)
    token.refresh_from_db()
    assert token.revoked_at is not None


@pytest.mark.django_db
def test_password_change_invalidates_existing_tokens(estate):
    user = estate["user"]
    token = APIToken.objects.create(
        user=user, organization=estate["org"], digest="f" * 64, expires_at=timezone.now() + timedelta(hours=1)
    )
    user.set_password("A-new-unique-password-2026!")
    user.save()
    token.refresh_from_db()
    assert token.revoked_at is not None


@pytest.mark.django_db
def test_passive_schedule_enforces_grant_and_refuses_active(estate):
    row = operations.schedule_assessment(
        estate["org"], estate["user"], estate["asset"], estate["profile"], 24
    )
    assert row.owner == estate["user"]
    profile = m.ScanProfile.objects.get(slug="lab-staging-dast")
    with pytest.raises(ValidationError):
        operations.schedule_assessment(estate["org"], estate["user"], estate["asset"], profile, 24)


@pytest.mark.django_db
def test_retention_preview_then_remove_only_expired_evidence(estate):
    oldpath = phishing.save_private(b"expired fixture")
    newpath = phishing.save_private(b"recent fixture")
    old = m.EmailAnalysis.objects.create(
        organization=estate["org"], sha256="e" * 64, raw_path=oldpath, state="COMPLETED"
    )
    new = m.EmailAnalysis.objects.create(
        organization=estate["org"], sha256="a" * 64, raw_path=newpath, state="COMPLETED"
    )
    m.EmailAnalysis.objects.filter(pk=old.pk).update(created_at=timezone.now() - timedelta(days=400))
    call_command("purge_retained")
    assert phishing.read_private(oldpath).exists()
    call_command("purge_retained", apply=True)
    old.refresh_from_db()
    new.refresh_from_db()
    assert old.state == "ARCHIVED" and old.raw_path == "" and not phishing.read_private(oldpath).exists()
    assert new.state == "COMPLETED" and phishing.read_private(newpath).exists()


@pytest.mark.django_db
def test_awareness_requires_second_approver_and_never_collects_credentials(estate, client):
    org = estate["org"]
    domain = m.Asset.objects.create(
        organization=org, name="Email", hostname="acme.example", asset_type="EMAIL_DOMAIN", state="VERIFIED"
    )
    campaign = phishing.create_campaign(
        org, estate["user"], "Authorized exercise", domain, [estate["user"].pk]
    )
    with pytest.raises(ValidationError):
        phishing.approve_campaign(campaign, estate["user"])
    org.is_demo = True
    org.save()
    phishing.approve_campaign(campaign, estate["user"])
    campaign.refresh_from_db()
    with patch("apps.core.tasks.send_awareness_batch.delay"):
        phishing.launch_campaign(campaign, estate["user"])
    phishing.send_campaign_batch(campaign.pk)
    recipient = campaign.recipients.get()
    assert recipient.delivery_state == "ACCEPTED_BY_SMTP"
    from apps.core.crypto import decrypt

    token = decrypt(recipient.token_ciphertext)["token"]
    assert (
        client.post(
            "/training/" + token + "/", {"action": "COMPLETED", "password": "never-save-me"}
        ).status_code
        == 400
    )
    assert not m.AwarenessEvent.objects.filter(kind="COMPLETED").exists()
    assert client.post("/training/" + token + "/", {"action": "COMPLETED"}).status_code == 200
    recipient.refresh_from_db()
    assert recipient.completed_at is not None
