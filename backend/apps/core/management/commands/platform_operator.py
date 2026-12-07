from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from apps.accounts.models import User
from apps.core.models import Organization, OrganizationMembership
from apps.core.audit import record


class Command(BaseCommand):
    help = "Attach an existing superuser to a specific organization for accountable operator access."

    def add_arguments(self, parser):
        parser.add_argument("--email", required=True)
        parser.add_argument("--organization", required=True)

    @transaction.atomic
    def handle(self, *args, **options):
        user = User.objects.get(email=options["email"])
        org = Organization.objects.get(slug=options["organization"])
        if not user.is_superuser or not user.is_active:
            raise CommandError("Create an active platform superuser first with createsuperuser.")
        row, _ = OrganizationMembership.objects.update_or_create(
            organization=org, user=user, defaults={"role": "PLATFORM_OPERATIONS", "active": True}
        )
        record(org, user, "platform.operator_attached", row)
        self.stdout.write(
            "Operator membership added. MFA remains required. Access is scoped to this organization."
        )
