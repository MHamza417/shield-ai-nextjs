import os
from datetime import timedelta
from decimal import Decimal
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.core.management import call_command
from django.db import transaction
from django.utils import timezone
from apps.accounts.models import User
from apps.core import models as m
from apps.core.audit import record
from apps.core.services.findings import recalculate, snapshot_score
from shield_domain.risk import fingerprint


class Command(BaseCommand):
    help = "Seed a labelled, permissioned development lab; never performs a network assessment."

    @transaction.atomic
    def handle(self, *args, **options):
        if os.getenv("ALLOW_DEMO_SEED", "").lower() not in {"1", "true"} or settings.SETTINGS_MODULE.endswith(
            "production"
        ):
            raise CommandError("Demo seed is development-only and requires ALLOW_DEMO_SEED=True.")
        password = os.getenv("DEMO_PASSWORD", "")
        if len(password) < 16:
            raise CommandError(
                "Generate a unique DEMO_PASSWORD using scripts/init_env.py (at least 16 characters)."
            )
        call_command("bootstrap", stdout=self.stdout)
        org, _ = m.Organization.objects.get_or_create(
            slug="dpo-shield-security-lab",
            defaults={"name": "DPO Shield Security Lab", "plan": "PROFESSIONAL", "is_demo": True},
        )
        if not org.is_demo:
            raise CommandError("An existing non-demo organization uses this slug. No data changed.")
        owner = None
        for email, name, role in [
            ("admin@shield.test", "Lab Admin", "OWNER"),
            ("soc@shield.test", "Sam Analyst", "SOC_ANALYST"),
            ("it@shield.test", "Alex IT", "IT_ADMIN"),
            ("auditor@shield.test", "Jordan Auditor", "AUDITOR"),
        ]:
            user, created = User.objects.get_or_create(email=email, defaults={"first_name": name})
            if created:
                user.set_password(password)
                user.save()
            m.OrganizationMembership.objects.get_or_create(
                organization=org, user=user, defaults={"role": role}
            )
            if role == "OWNER":
                owner = user
        for name, url, asset_type, host in [
            ("Juice Shop · isolated lab", "http://lab-proxy:3000", "WEB_APPLICATION", "juice-shop"),
            ("WebGoat · isolated lab", "http://lab-proxy:8080/WebGoat/", "WEB_APPLICATION", "webgoat"),
            ("Shield training email domain", "", "EMAIL_DOMAIN", "shield.test"),
        ]:
            asset, created = m.Asset.objects.get_or_create(
                organization=org,
                name=name,
                defaults={
                    "url": url,
                    "hostname": host,
                    "asset_type": asset_type,
                    "environment": "LAB",
                    "criticality": "HIGH",
                    "internet_facing": False,
                    "state": "SCAN_AUTHORIZED" if url else "VERIFIED",
                    "notes": "DEMO ONLY: fictional local lab asset. No public ownership assertion. Re-seeding never renews expired scope.",
                },
            )
            if created:
                m.AssetVerification.objects.create(
                    organization=org,
                    asset=asset,
                    method="MANUAL",
                    successful=True,
                    evidence="Development fixture: local container controlled by the installer.",
                    verified_by=owner,
                )
                if url:
                    m.AssetAuthorization.objects.create(
                        organization=org,
                        asset=asset,
                        approved_by=owner,
                        scope=url,
                        evidence="Development-only permission for installer-controlled local container. This is not authorization for public targets.",
                        approved_profiles=["passive", "web-dast-safe", "lab-staging-dast"],
                        expires_at=timezone.now() + timedelta(days=7),
                    )
        target = m.Asset.objects.get(organization=org, name="Juice Shop · isolated lab")
        examples = [
            (
                "Review dependency patch process",
                "8.9",
                "CONFIRMED",
                "Illustrative dependency exposure, without a claimed CVE. Inventory the deployed version and verify the vendor patch before acting.",
            ),
            (
                "Review application Content Security Policy",
                "5.0",
                "TRIAGED",
                "Define and test a restrictive CSP. This is a labelled example; no scanner output is being asserted.",
            ),
            (
                "Review cookie security attributes",
                "3.0",
                "IN_PROGRESS",
                "Check session cookies for Secure, HttpOnly and SameSite attributes in the real assessment response.",
            ),
            (
                "Document backup restoration evidence",
                "2.0",
                "NEW",
                "Record a successful restore drill and its scope; this demonstration item is not a system scan.",
            ),
        ]
        for index, (title, cvss, status, fix) in enumerate(examples):
            fp = fingerprint(org.pk, target.pk, issue_key="demo:" + str(index))
            finding, created = m.Finding.objects.get_or_create(
                organization=org,
                fingerprint=fp,
                defaults={
                    "asset": target,
                    "title": title,
                    "source": "DEMO",
                    "cvss": Decimal(cvss),
                    "status": status,
                    "is_demo": True,
                    "description": "DEMO EXAMPLE — manually seeded training data.",
                    "evidence": "Illustrative only. No network assessment produced this finding.",
                    "recommendation": fix,
                    "sla_deadline": timezone.now() + timedelta(days=7),
                },
            )
            if created:
                recalculate(finding)
                finding.save()
                m.Finding.objects.filter(pk=finding.pk).update(
                    first_seen=timezone.now() - timedelta(days=2 + index * 3)
                )
                m.FindingHistory.objects.create(
                    organization=org,
                    finding=finding,
                    actor=owner,
                    old_status="",
                    new_status=status,
                    note="DEMO EXAMPLE: illustrative lifecycle record.",
                )
        m.Notification.objects.get_or_create(
            organization=org,
            dedupe_key="demo:welcome",
            defaults={
                "title": "Your authorized lab workspace is ready",
                "body": "Start the lab containers, then run a passive assessment to replace examples with measured evidence.",
                "severity": "INFO",
            },
        )
        for kind, name in [
            ("WAZUH", "Wazuh endpoint monitoring"),
            ("GREENBONE", "Greenbone infrastructure audit"),
            ("ZAP", "OWASP ZAP web assessment"),
        ]:
            m.Integration.objects.get_or_create(
                organization=org, kind=kind, defaults={"name": name, "health": "NOT_CONFIGURED"}
            )
        if not m.SecurityScoreSnapshot.objects.for_org(org).exists():
            snapshot_score(org)
        if not m.AuditLog.objects.for_org(org).filter(action="demo.seeded").exists():
            record(org, owner, "demo.seeded", metadata={"label": "DEMO ONLY"})
        self.stdout.write(
            self.style.SUCCESS(
                "Development lab seeded. Accounts: admin@shield.test, soc@shield.test, it@shield.test, auditor@shield.test. Password: the unique DEMO_PASSWORD in your .env. MFA enrollment is required. No scans or emails were sent."
            )
        )
