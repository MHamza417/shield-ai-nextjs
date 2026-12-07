"""Single init container owns schema migration; web/worker replicas never race it."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings.development")
import django

django.setup()
from django.core.management import call_command  # noqa: E402

call_command("migrate", interactive=False)
call_command("bootstrap")
if os.getenv("ALLOW_DEMO_SEED", "").lower() in {"1", "true"} and not os.environ[
    "DJANGO_SETTINGS_MODULE"
].endswith("production"):
    call_command("seed_demo")
