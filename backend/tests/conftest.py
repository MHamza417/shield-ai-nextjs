import pytest
import pyotp
from django.core.cache import cache
from django.core.management import call_command
from django.utils import timezone
from datetime import timedelta
from apps.accounts.models import User
from apps.core import models as m
from apps.core.crypto import encrypt


@pytest.fixture(autouse=True)
def clean_cache(settings, tmp_path):
    cache.clear()
    settings.PRIVATE_MEDIA_ROOT = tmp_path / "quarantine"
    yield
    cache.clear()


@pytest.fixture
def estate(db):
    call_command("bootstrap", verbosity=0)
    org = m.Organization.objects.create(name="Acme", slug="acme")
    other = m.Organization.objects.create(name="Other", slug="other")
    secret = pyotp.random_base32()
    user = User.objects.create_user(
        "owner@acme.example",
        "Unique-test-password-2026!",
        first_name="Owner",
        mfa_enabled=True,
        totp_ciphertext=encrypt({"secret": secret}),
    )
    m.OrganizationMembership.objects.create(organization=org, user=user, role="OWNER")
    asset = m.Asset.objects.create(
        organization=org,
        name="Acme application",
        url="https://app.acme.example",
        hostname="app.acme.example",
        state="SCAN_AUTHORIZED",
        environment="STAGING",
    )
    foreign = m.Asset.objects.create(
        organization=other, name="Secret other app", url="https://other.example", hostname="other.example"
    )
    profile = m.ScanProfile.objects.get(slug="passive")
    auth = m.AssetAuthorization.objects.create(
        organization=org,
        asset=asset,
        approved_by=user,
        evidence="Explicit permission for assessment",
        scope=asset.url,
        approved_profiles=[profile.slug],
        expires_at=timezone.now() + timedelta(days=1),
    )
    return {
        "org": org,
        "other": other,
        "user": user,
        "secret": secret,
        "asset": asset,
        "foreign": foreign,
        "profile": profile,
        "auth": auth,
    }


@pytest.fixture
def authed(client, estate):
    client.force_login(estate["user"])
    session = client.session
    session["mfa_verified"] = True
    session["organization_id"] = str(estate["org"].pk)
    session.save()
    return client


@pytest.fixture
def finding(estate):
    return m.Finding.objects.create(
        organization=estate["org"],
        asset=estate["asset"],
        fingerprint="a" * 64,
        title="Measured observation",
        source="BUILTIN",
        risk_score=70,
        cvss=8,
        severity="HIGH",
        evidence="Concrete observed evidence",
        recommendation="Review and fix",
    )
