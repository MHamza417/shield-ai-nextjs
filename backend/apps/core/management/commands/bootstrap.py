from django.core.management.base import BaseCommand
from django.contrib.auth.models import Permission
from django.contrib.contenttypes.models import ContentType
from apps.accounts.permissions import ROLE_PERMISSIONS
from apps.core.models import ScanProfile, PlatformPolicy, ComplianceFramework, ComplianceControl, Organization

PROFILES = [
    {
        "slug": "passive",
        "name": "Passive / non-intrusive",
        "engine": "BUILTIN",
        "description": "One pinned HTTP response, headers and verified TLS certificate. No redirects, crawling, authentication or exploitation.",
        "timeout_seconds": 30,
        "max_requests": 1,
        "intrusiveness": "PASSIVE",
        "production_allowed": True,
    },
    {
        "slug": "safe-infrastructure",
        "name": "Safe vulnerability assessment",
        "engine": "GREENBONE",
        "description": "Reviewed Greenbone non-destructive scan configuration and explicit IP scope. Operator must configure an approved scan_config_id, scanner_id and port list.",
        "timeout_seconds": 3600,
        "max_requests": 500,
        "intrusiveness": "ACTIVE",
        "production_allowed": True,
    },
    {
        "slug": "authenticated-audit",
        "name": "Authenticated infrastructure audit",
        "engine": "GREENBONE",
        "description": "Reviewed authenticated audit with encrypted SSH credential reference. Runs only in the operator-approved UTC maintenance window.",
        "timeout_seconds": 3600,
        "max_requests": 500,
        "intrusiveness": "ACTIVE",
        "production_allowed": True,
        "authentication_allowed": True,
        "policy": {"utc_hours": [1, 2, 3]},
    },
    {
        "slug": "web-dast-safe",
        "name": "Web DAST safe",
        "engine": "ZAP",
        "description": "Bounded spider and passive ZAP rules on an exact origin and path. No active scanner plugins. Dedicated target-only network required.",
        "timeout_seconds": 600,
        "max_requests": 100,
        "intrusiveness": "PASSIVE",
        "production_allowed": True,
        "policy": {"spider_depth": 2, "spider_children": 5},
    },
    {
        "slug": "lab-staging-dast",
        "name": "Lab / staging DAST",
        "engine": "ZAP",
        "description": "Explicitly confirmed lab or staging assessment. Reviewed active rule allowlist; production blocked. Target-only network required.",
        "timeout_seconds": 900,
        "max_requests": 100,
        "intrusiveness": "ACTIVE",
        "production_allowed": False,
        "allowed_plugins": ["10020", "10021", "10038"],
        "policy": {"spider_depth": 2, "spider_children": 5},
    },
    {
        "slug": "custom-enterprise",
        "name": "Custom enterprise (operator review required)",
        "engine": "GREENBONE",
        "description": "Disabled until a platform operator reviews target, credentials, plugins, rate enforcement, maintenance window and stop conditions.",
        "timeout_seconds": 1800,
        "max_requests": 100,
        "intrusiveness": "ACTIVE",
        "production_allowed": False,
        "enabled": False,
    },
]
# Concise independent summaries, not copies of paid standards or a complete certification library.
FRAMEWORKS = [
    (
        "NIST CSF",
        "2.0",
        "https://www.nist.gov/cyberframework",
        [
            (
                "ID.AM",
                "Asset visibility",
                "Maintain accountable inventories and review the coverage of monitored assets.",
            ),
            (
                "DE.CM",
                "Continuous monitoring",
                "Review security telemetry and investigate anomalies within an agreed timeframe.",
            ),
            (
                "RS.MA",
                "Incident management",
                "Maintain an authorized response process, decisions and recovery evidence.",
            ),
        ],
    ),
    (
        "CIS Controls",
        "v8",
        "https://www.cisecurity.org/controls/v8",
        [
            (
                "1",
                "Enterprise asset inventory",
                "Identify assets, owners, approved scope and unsupported systems.",
            ),
            (
                "7",
                "Vulnerability management",
                "Prioritize measured exposure, assign remediation and verify outcomes.",
            ),
            (
                "14",
                "Security awareness",
                "Run authorized training and use aggregated results to improve guidance.",
            ),
        ],
    ),
    (
        "ISO/IEC 27001",
        "2022",
        "https://www.iso.org/standard/27001",
        [
            (
                "A.5.9",
                "Information and asset inventory",
                "Record ownership, business context and lifecycle responsibility.",
            ),
            (
                "A.8.8",
                "Technical vulnerability handling",
                "Assess technical exposure, documented risk decisions and verified remediation.",
            ),
        ],
    ),
    (
        "SOC 2",
        "Trust Services Criteria",
        "https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services",
        [
            (
                "CC6",
                "Logical access readiness",
                "Collect evidence of role boundaries, MFA, revocation and access reviews.",
            ),
            (
                "CC7",
                "System operations readiness",
                "Maintain evidence of monitoring, investigation and response responsibilities.",
            ),
        ],
    ),
    (
        "PCI DSS",
        "4.0.1",
        "https://www.pcisecuritystandards.org/document_library/",
        [
            (
                "6",
                "Secure systems readiness",
                "Track authorized vulnerability assessment and timely remediation for in-scope systems.",
            ),
            (
                "10",
                "Logging readiness",
                "Preserve and review security events with accountable access and retention.",
            ),
        ],
    ),
]


class Command(BaseCommand):
    help = "Idempotently create centrally controlled profiles, scoped permissions and illustrative readiness controls."

    def handle(self, *args, **options):
        PlatformPolicy.objects.get_or_create(pk=1)
        for profile in PROFILES:
            defaults = dict(profile)
            slug = defaults.pop("slug")
            ScanProfile.objects.get_or_create(slug=slug, defaults=defaults)
        ct = ContentType.objects.get_for_model(Organization)
        for permission in set().union(*ROLE_PERMISSIONS.values()):
            Permission.objects.get_or_create(
                content_type=ct, codename=permission.replace(".", "_"), defaults={"name": permission}
            )
        for name, version, url, controls in FRAMEWORKS:
            framework, _ = ComplianceFramework.objects.get_or_create(
                name=name,
                defaults={
                    "version": version,
                    "source": url,
                    "description": "Illustrative readiness summaries; not certification or full standard text.",
                },
            )
            for code, title, guidance in controls:
                ComplianceControl.objects.get_or_create(
                    framework=framework, code=code, defaults={"title": title, "guidance": guidance}
                )
        self.stdout.write(
            self.style.SUCCESS(
                "Profiles, membership permissions and readiness controls are available. Existing operator settings were preserved."
            )
        )
