import socket
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from unittest.mock import patch
import pytest
from shield_domain import network, phishing, risk, workflow, signing
from shield_domain.redaction import redact


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://example.com",
        "http://u:p@example.com",
        "http://example.com/#x",
        "http://example.com/\nX:evil",
        "http://metadata.google.internal/",
        "http://instance-data/",
        "http://example.com\\@127.0.0.1/",
        "http://[::1%25eth0]/",
    ],
)
def test_forbidden_url_syntax(url):
    with pytest.raises(network.NetworkDenied):
        network.parse_url(url)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.169.254",
        "100.100.100.200",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "2001:db8::1",
    ],
)
def test_ssrf_special_addresses_rejected(address):
    def resolver(*a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 80))]

    with pytest.raises(network.NetworkDenied):
        network.resolve_target("http://example.com", resolver=resolver)


def test_mixed_public_private_dns_rebinding_rejected():
    def resolver(*a, **kw):
        return [(2, 1, 6, "", ("8.8.8.8", 80)), (2, 1, 6, "", ("127.0.0.1", 80))]

    with pytest.raises(network.NetworkDenied):
        network.resolve_target("http://example.com", resolver=resolver)


def test_exact_operator_internal_scope():
    def resolver(*a, **kw):
        return [(2, 1, 6, "", ("127.0.0.1", 3000))]

    assert network.resolve_target(
        "http://lab:3000", internal_allowlist=[("lab", 3000)], resolver=resolver
    ).addresses == ("127.0.0.1",)
    with pytest.raises(network.NetworkDenied):
        network.resolve_target("http://other:3000", internal_allowlist=[("lab", 3000)], resolver=resolver)


def test_internal_allowlist_never_allows_metadata():
    def resolver(*a, **kw):
        return [(2, 1, 6, "", ("169.254.169.254", 80))]

    with pytest.raises(network.NetworkDenied):
        network.resolve_target("http://lab", internal_allowlist=[("lab", 80)], resolver=resolver)


def test_public_dns_pin_and_host():
    target = network.Target("http://example.com/a", "http", "example.com", 80, "/a", ("8.8.8.8",))
    with (
        patch.object(network, "resolve_target", return_value=target),
        patch.object(network.http.client, "HTTPConnection") as connection,
    ):
        response = connection.return_value.getresponse.return_value
        response.status = 302
        response.getheaders.return_value = [("Location", "http://127.0.0.1/admin")]
        response.read.return_value = b""
        result = network.fetch(target.url)
        connection.assert_called_once_with("8.8.8.8", 80, timeout=10)
        assert connection.return_value.request.call_args.kwargs["headers"]["Host"] == "example.com"
        assert result["status"] == 302
        assert connection.return_value.request.call_count == 1


def test_response_size_limit():
    target = network.Target("http://example.com/", "http", "example.com", 80, "/", ("8.8.8.8",))
    with (
        patch.object(network, "resolve_target", return_value=target),
        patch.object(network.http.client, "HTTPConnection") as conn,
    ):
        conn.return_value.getresponse.return_value.read.return_value = b"12345"
        with pytest.raises(network.NetworkDenied):
            network.fetch(target.url, limit=4)


@pytest.mark.parametrize(
    "raw", [b"", b"not an email", b"From: x\x00\n\nbody", b"x" * (phishing.MAX_EMAIL + 1)]
)
def test_reject_invalid_eml(raw):
    with pytest.raises(phishing.EmailRejected):
        phishing.analyze(raw)


def test_uploaded_authentication_results_are_not_trusted():
    result = phishing.analyze(
        b"From: sender@example.com\nSubject: Test\nAuthentication-Results: trusted.example; spf=pass; dkim=pass; dmarc=pass\n\nHello"
    )
    assert result["authentication"]["trusted"] is False
    assert result["authentication"]["spf"] == "unknown"


def test_inert_html_url_and_attachment_handling():
    msg = EmailMessage()
    msg["From"] = "sender@example.com"
    msg["Subject"] = "Urgent: verify your account"
    msg.set_content("hello")
    msg.add_alternative(
        '<a href="http://127.0.0.1/admin">Review</a><script>alert(1)</script>', subtype="html"
    )
    msg.add_attachment(
        b"MZ harmless fixture", maintype="application", subtype="octet-stream", filename="../../invoice.exe"
    )
    with patch("socket.create_connection", side_effect=AssertionError("No network expected")):
        data = phishing.analyze(msg.as_bytes())
    assert data["attachments"][0]["filename"] == "invoice.exe"
    assert data["attachments"][0]["unsafe"] and data["attachments"][0]["quarantine"]
    assert data["urls"][0]["value"] == "http://127.0.0.1/admin"
    assert data["risk"] >= 45


def test_mime_bomb_rejected():
    msg = EmailMessage()
    msg["From"] = "x@example.com"
    msg["Subject"] = "Parts"
    msg.set_content("hello")
    for i in range(81):
        msg.add_attachment(b"fixture", maintype="text", subtype="plain", filename=f"{i}.txt")
    with pytest.raises(phishing.EmailRejected):
        phishing.analyze(msg.as_bytes())


def test_risk_is_deterministic_monotonic_and_bounded():
    inputs = {
        "cvss": 9.8,
        "epss": 0.95,
        "kev": True,
        "criticality": "MISSION_CRITICAL",
        "internet_facing": True,
        "production": True,
        "age_days": 120,
        "detections": 4,
    }
    assert risk.score_finding(**inputs) == risk.score_finding(**inputs)
    assert risk.score_finding(**inputs)["score"] == "100.00"
    assert float(risk.score_finding(cvss=8, kev=True)["score"]) > float(risk.score_finding(cvss=8)["score"])
    with pytest.raises(ValueError):
        risk.score_finding(cvss="NaN")


def test_unmeasured_score_is_not_fake_100():
    assert risk.security_score([], asset_count=10, assessed_assets=0)["score"] is None
    assert risk.security_score([], asset_count=10, assessed_assets=2)["coverage"] == "20.00"


def test_accepted_risk_remains_in_posture():
    assert (
        risk.security_score(
            [{"risk_score": 90, "status": "RISK_ACCEPTED"}], asset_count=1, assessed_assets=1
        )["score"]
        != "100.00"
    )
    assert (
        risk.security_score(
            [{"risk_score": 90, "status": "VERIFIED_FIXED"}], asset_count=1, assessed_assets=1
        )["score"]
        == "100.00"
    )


def test_fingerprint_keeps_tenant_and_issue_boundaries():
    a = risk.fingerprint("org-a", "asset", issue_key="header:csp")
    assert a != risk.fingerprint("org-b", "asset", issue_key="header:csp")
    assert a != risk.fingerprint("org-a", "asset", issue_key="header:hsts")


@pytest.mark.parametrize(
    "old,new,kwargs",
    [
        ("NEW", "VERIFIED_FIXED", {}),
        ("VERIFICATION_PENDING", "VERIFIED_FIXED", {"evidence": "fixed"}),
        ("TRIAGED", "RISK_ACCEPTED", {"evidence": "reason"}),
        ("NEW", "FALSE_POSITIVE", {"evidence": "reason"}),
    ],
)
def test_illegal_lifecycle_transitions_rejected(old, new, kwargs):
    with pytest.raises(workflow.PolicyError):
        workflow.transition(old, new, **kwargs)


@pytest.mark.parametrize(
    "change",
    [
        {"global_paused": True},
        {"org_paused": True},
        {"expired": True},
        {"revoked": True},
        {"wrong_profile": True},
        {"production": True},
        {"network": True},
        {"active": True},
    ],
)
def test_scan_authorization_fails_closed(change):
    a = {"state": "SCAN_AUTHORIZED", "environment": "STAGING", "asset_type": "WEBSITE"}
    grant = {"expires_at": datetime.now(timezone.utc) + timedelta(days=1), "approved_profiles": ["safe"]}
    profile = {"slug": "safe", "production_allowed": False, "intrusiveness": "PASSIVE"}
    flags = {k: v for k, v in change.items() if k in {"global_paused", "org_paused"}}
    if change.get("expired"):
        grant["expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=1)
    if change.get("revoked"):
        grant["revoked"] = True
    if change.get("wrong_profile"):
        profile["slug"] = "unapproved"
    if change.get("production"):
        a["environment"] = "PRODUCTION"
    if change.get("network"):
        a["asset_type"] = "NETWORK_RANGE"
    if change.get("active"):
        profile["intrusiveness"] = "ACTIVE"
    with pytest.raises(workflow.PolicyError):
        workflow.check_authorization(a, grant, profile, **flags)


def test_signature_rejects_tamper_expiry_and_weak_key():
    key = "secret-" * 10
    body = b'{"event":"authorized"}'
    headers = signing.signed_headers(key, body)
    assert signing.verify_signature(key, headers, body)
    assert not signing.verify_signature(key, headers, b"changed")
    assert not signing.verify_signature(key, headers, body, now=time.time() + 120)
    assert not signing.verify_signature("short", headers, body)


def test_nested_secret_redaction():
    data = redact(
        {
            "password": "never-export",
            "nested": {"api_key": "secret", "detail": "Contact user@customer.example from 10.0.0.1"},
        }
    )
    assert (
        "never-export" not in str(data)
        and "user@customer.example" not in str(data)
        and "10.0.0.1" not in str(data)
    )
