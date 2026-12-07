"""Prepare vendor-supported local scanner stacks without starting or scanning anything.

Requires Docker for the later deployment and dev requirements for YAML/bcrypt.
The downloaded vendor configuration and generated passwords stay under .vendor
and .env; neither belongs in source archives. Review before starting services.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
from urllib.request import urlopen
import yaml
import bcrypt
from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / ".vendor"


def update_env(key, value):
    path = ROOT / ".env"
    lines = path.read_text().splitlines()
    found = False
    for i, line in enumerate(lines):
        if line.startswith(key + "="):
            lines[i] = key + "=" + value
            found = True
    if not found:
        lines.append(key + "=" + value)
    path.write_text("\n".join(lines) + "\n")
    path.chmod(0o600)


def unique(key):
    value = dotenv_values(ROOT / ".env").get(key)
    if not value:
        value = secrets.token_urlsafe(24) + "Aa1!"
        update_env(key, value)
    return value


def wazuh():
    checkout = VENDOR / "wazuh"
    if checkout.exists():
        raise SystemExit(
            "Wazuh configuration already exists; existing credentials and vendor files were preserved."
        )
    subprocess.run(
        [
            "git",
            "clone",
            "--depth",
            "1",
            "--branch",
            "v4.14.8",
            "https://github.com/wazuh/wazuh-docker.git",
            str(checkout),
        ],
        check=True,
    )
    base = checkout / "single-node"
    config = base / "docker-compose.yml"
    data = yaml.safe_load(config.read_text())
    data["name"] = "shield-wazuh"
    passwords = {
        "SecretPassword": unique("WAZUH_INDEXER_PASSWORD"),
        "MyS3cr37P450r.*-": unique("WAZUH_API_PASSWORD"),
    }
    dashboard_password = unique("WAZUH_DASHBOARD_PASSWORD")
    update_env("WAZUH_API_USERNAME", "wazuh-wui")
    for service in data["services"].values():
        service["ports"] = [
            "127.0.0.1:" + str(port).replace("443:5601", "9443:5601") for port in service.get("ports", [])
        ]
        env = service.get("environment", [])
        service["environment"] = [
            entry.replace("SecretPassword", passwords["SecretPassword"])
            .replace("MyS3cr37P450r.*-", passwords["MyS3cr37P450r.*-"])
            .replace("DASHBOARD_PASSWORD=kibanaserver", "DASHBOARD_PASSWORD=" + dashboard_password)
            for entry in env
        ]
    # API and Filebeat share the generated manager identity for this local lab only.
    manager = data["services"]["wazuh.manager"]
    manager["volumes"] += ["./config/wazuh_api/api.yaml:/var/ossec/api/configuration/api.yaml:ro"]
    api_dir = base / "config/wazuh_api"
    api_dir.mkdir(parents=True, exist_ok=True)
    (api_dir / "api.yaml").write_text(
        yaml.safe_dump(
            {
                "host": "0.0.0.0",
                "port": 55000,
                "https": {
                    "enabled": True,
                    "key": "/etc/ssl/filebeat.key",
                    "cert": "/etc/ssl/filebeat.pem",
                    "use_ca": False,
                },
            }
        )
    )
    internal = base / "config/wazuh_indexer/internal_users.yml"
    users = yaml.safe_load(internal.read_text())
    users = {key: value for key, value in users.items() if key in {"_meta", "admin", "kibanaserver"}}
    users["admin"]["hash"] = bcrypt.hashpw(passwords["SecretPassword"].encode(), bcrypt.gensalt()).decode()
    users["kibanaserver"]["hash"] = bcrypt.hashpw(dashboard_password.encode(), bcrypt.gensalt()).decode()
    internal.write_text(yaml.safe_dump(users, sort_keys=False))
    internal.chmod(0o600)
    for path in [
        base / "config/wazuh_dashboard/wazuh.yml",
        base / "config/wazuh_dashboard/opensearch_dashboards.yml",
    ]:
        text = path.read_text()
        for old, new in passwords.items():
            text = text.replace(old, new)
        text = text.replace("password: kibanaserver", "password: " + dashboard_password)
        path.write_text(text)
        path.chmod(0o600)
    config.write_text(
        "# Derived from Wazuh v4.14.8, GPL-2.0. Local-only configuration; generated credentials.\n"
        + yaml.safe_dump(data, sort_keys=False)
    )
    config.chmod(0o600)
    print("Prepared Wazuh 4.14.8 with unique credentials and loopback-only management ports.")
    print("Next: cd .vendor/wazuh/single-node")
    print("docker compose -f generate-indexer-certs.yml run --rm generator")
    print("docker compose up -d")


def greenbone():
    folder = VENDOR / "greenbone"
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / "compose.yaml"
    if target.exists():
        raise SystemExit("Greenbone configuration already exists; operator modifications were preserved.")
    url = "https://greenbone.github.io/docs/latest/_static/compose.yaml"
    with urlopen(url, timeout=30) as response:
        raw = response.read(2 * 1024 * 1024)
    data = yaml.safe_load(raw)
    data["name"] = "shield-greenbone"
    if "gvmd" not in data.get("services", {}) or "ospd-openvas" not in data["services"]:
        raise SystemExit("Unexpected vendor manifest. No deployment files were created.")
    # Keep scanner traffic off the app database and restrict this sample to the local lab.
    data["networks"] = {
        "default": {"internal": True},
        "lab_targets": {"external": True, "name": "dpo-shield_lab_targets"},
    }
    for name, service in data["services"].items():
        if service.get("ports"):
            service["ports"] = [
                str(p).replace("127.0.0.1:443:443", "127.0.0.1:9444:443") for p in service["ports"]
            ]
        if name in {"ospd-openvas", "openvasd"}:
            service["networks"] = ["default", "lab_targets"]
    target.write_text(
        "# Retrieved from the official Greenbone Community container manifest; inspect current image digests before use.\n"
        + yaml.safe_dump(data, sort_keys=False)
    )
    (folder / "source.json").write_text(
        json.dumps({"url": url, "sha256": hashlib.sha256(raw).hexdigest()}, indent=2)
    )
    unique("GREENBONE_PASSWORD")
    update_env("GREENBONE_USERNAME", "admin")
    print("Prepared complete vendor Greenbone stack, including its own PostgreSQL, feeds and GMP socket.")
    print("Next: docker compose -f .vendor/greenbone/compose.yaml pull")
    print(
        "Then pin resolved image digests, start with up -d, and immediately set the generated admin password using the documented Greenbone procedure."
    )
    print("No Greenbone service is reachable through the Shield application database network.")


parser = argparse.ArgumentParser()
parser.add_argument("stack", choices=["wazuh", "greenbone"])
args = parser.parse_args()
if not (ROOT / ".env").exists():
    raise SystemExit("Run backend/scripts/init_env.py first.")
os.umask(0o077)
VENDOR.mkdir(exist_ok=True)
(wazuh if args.stack == "wazuh" else greenbone)()
