# Docker services

`compose.yml` describes Next.js, Django/Gunicorn, a singleton bootstrap, MySQL, Valkey, separate Celery workers, one scheduler, the isolated local scanner gateway and Nginx. The UI is exposed only at `127.0.0.1:3000` in local mode. Database/broker/scanner management ports are not published.

`compose.security.yml` adds optional profiles: `lab` for owned vulnerable training containers, `security` for ZAP, `antivirus` for ClamAV. Mailpit is available on loopback 8025 with the lab profile. Wazuh/Greenbone remain separately prepared vendor stacks.

```sh
python backend/scripts/init_env.py
docker compose -f compose.yml -f compose.security.yml --profile lab config --quiet
docker compose -f compose.yml -f compose.security.yml --profile lab up -d --build
docker compose logs --tail 100 shield-web frontend worker
docker compose exec shield-web python manage.py check
```

Use a fresh extraction or explicitly switch the environment when moving from native preview to Docker. Never delete existing volumes to fix startup errors without a verified backup. Production requires the production override, real TLS and a secured HTTPS scanner gateway; see `PRODUCTION_DEPLOYMENT.md`.

The `frontend` network uses `172.29.81.0/24`; Nginx has `172.29.81.10` and is the only trusted IP-forwarding peer. Change both the subnet/address and `TRUSTED_PROXY_CIDRS` together if this subnet conflicts with your infrastructure. Do not expose Gunicorn directly.
