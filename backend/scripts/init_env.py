#!/usr/bin/env python3
"""Create development secrets once. Never overwrite an existing .env."""

from pathlib import Path
import argparse
import base64
import secrets

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser()
parser.add_argument(
    "--native", action="store_true", help="Use SQLite/eager tasks for a local smoke test only"
)
args = parser.parse_args()
path = root / ".env"
if path.exists():
    print(".env already exists; existing settings preserved.")
else:
    values = (root / ".env.example").read_text()
    generated = {
        "SECRET_KEY": secrets.token_urlsafe(64),
        "INTEGRATION_ENCRYPTION_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
        "GATEWAY_SIGNING_KEY": secrets.token_urlsafe(48),
        "LAB_PROXY_KEY": secrets.token_urlsafe(48),
        "DB_PASSWORD": secrets.token_urlsafe(24),
        "MYSQL_ROOT_PASSWORD": secrets.token_urlsafe(24),
        "ZAP_API_KEY": secrets.token_urlsafe(32),
        "DEMO_PASSWORD": secrets.token_urlsafe(18),
    }
    lines = []
    for line in values.splitlines():
        key = line.split("=", 1)[0]
        if key in generated:
            line = key + "=" + generated[key]
        lines.append(line)
    if args.native:
        lines.extend(["DB_ENGINE=sqlite", "LOCAL_EAGER=1", "GATEWAY_URL=http://127.0.0.1:8090"])
    path.write_text("\n".join(lines) + "\n")
    path.chmod(0o600)
    print("Created development configuration with unique secrets.")
