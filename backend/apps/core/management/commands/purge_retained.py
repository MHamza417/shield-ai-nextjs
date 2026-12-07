from datetime import timedelta
from django.core.management.base import BaseCommand
from django.utils import timezone
from django.db import transaction
from apps.core import models as m
from apps.core.services.phishing import read_private
from apps.core.audit import record


class Command(BaseCommand):
    help = "Preview or apply operational retention. Preserves findings, authorization, incidents, reports and audit evidence."

    def add_arguments(self, parser):
        parser.add_argument("--apply", action="store_true")

    def handle(self, *args, **options):
        now = timezone.now()
        for org in m.Organization.objects.all():
            cutoff = now - timedelta(days=org.retention_days)
            emails = (
                m.EmailAnalysis.objects.for_org(org).filter(created_at__lt=cutoff).exclude(state="ARCHIVED")
            )
            checks = m.UptimeCheck.objects.for_org(org).filter(created_at__lt=cutoff)
            telemetry = m.AgentTelemetry.objects.for_org(org).filter(created_at__lt=cutoff)
            counts = {
                "email_evidence": emails.count(),
                "uptime_samples": checks.count(),
                "agent_telemetry": telemetry.count(),
            }
            self.stdout.write(f"{org.slug}: {counts}; mode={'apply' if options['apply'] else 'preview'}")
            if not options["apply"]:
                continue
            # Files are removed only for records explicitly selected by the configured retention window.
            for email in emails:
                with transaction.atomic():
                    for attachment in email.attachments.all():
                        read_private(attachment.storage_path).unlink(missing_ok=True)
                    email.attachments.all().delete()
                    email.indicators.all().delete()
                    if email.raw_path:
                        read_private(email.raw_path).unlink(missing_ok=True)
                    email.raw_path = ""
                    email.analysis = {}
                    email.subject = "Archived under retention policy"
                    email.sender = ""
                    email.sender_domain = ""
                    email.analyst_notes = ""
                    email.state = "ARCHIVED"
                    email.save()
            checks.delete()
            telemetry.delete()
            m.Notification.objects.for_org(org).filter(created_at__lt=cutoff, read_at__isnull=False).delete()
            m.WebhookReceipt.objects.for_org(org).filter(created_at__lt=now - timedelta(days=1)).delete()
            if any(counts.values()):
                record(org, None, "retention.applied", metadata=counts)
