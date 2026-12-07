import imaplib
import os
import ssl
from django.core.management.base import BaseCommand, CommandError
from django.core.files.uploadedfile import SimpleUploadedFile
from apps.core.models import Organization
from apps.accounts.models import User
from apps.core.services.phishing import upload_email
from shield_domain.phishing import MAX_EMAIL


class Command(BaseCommand):
    help = "Ingest at most 20 unseen .eml messages from a dedicated organization reporting mailbox over verified IMAPS."

    def add_arguments(self, parser):
        parser.add_argument("--organization", required=True)
        parser.add_argument(
            "--reporter", required=True, help="Active organization member with phishing.write permission"
        )

    def handle(self, *args, **options):
        org = Organization.objects.get(slug=options["organization"])
        user = User.objects.get(email=options["reporter"], is_active=True)
        from apps.accounts.permissions import require

        require(user, org, "phishing.write")
        host = os.getenv("SHIELD_IMAP_HOST")
        login = os.getenv("SHIELD_IMAP_USER")
        password = os.getenv("SHIELD_IMAP_PASSWORD")
        if not all([host, login, password]):
            raise CommandError(
                "Configure the dedicated SHIELD_IMAP_HOST, SHIELD_IMAP_USER and SHIELD_IMAP_PASSWORD environment variables."
            )
        processed = 0
        with imaplib.IMAP4_SSL(
            host,
            port=int(os.getenv("SHIELD_IMAP_PORT", "993")),
            ssl_context=ssl.create_default_context(),
            timeout=20,
        ) as client:
            client.login(login, password)
            code, _ = client.select(os.getenv("SHIELD_IMAP_FOLDER", "INBOX"))
            if code != "OK":
                raise CommandError("The reporting folder is unavailable.")
            code, rows = client.uid("search", None, "UNSEEN")
            if code != "OK":
                raise CommandError("Could not query reporting messages.")
            for uid in rows[0].split()[:20]:
                code, data = client.uid("fetch", uid, "(RFC822.SIZE)")
                import re

                size = re.search(rb"RFC822.SIZE (\d+)", b" ".join(x for x in data if isinstance(x, bytes)))
                if code != "OK" or not size or int(size.group(1)) > MAX_EMAIL:
                    continue
                code, data = client.uid("fetch", uid, "(BODY.PEEK[])")
                if code != "OK":
                    continue
                raw = next((x[1] for x in data if isinstance(x, tuple)), None)
                if not raw:
                    continue
                import hashlib
                from apps.core.models import EmailAnalysis

                if (
                    not EmailAnalysis.objects.for_org(org)
                    .filter(sha256=hashlib.sha256(raw).hexdigest())
                    .exists()
                ):
                    upload_email(
                        org, user, SimpleUploadedFile("reported.eml", raw, content_type="message/rfc822")
                    )
                client.uid("store", uid, "+FLAGS", "(\\Seen)")
                processed += 1
        self.stdout.write(
            f"{processed} reporting messages processed. No attachments executed or links visited."
        )
