# Production deployment and traffic

This package provides a deployable architecture and safeguards. Live capacity, recovery and availability must be verified on the actual infrastructure. Local tests cannot establish that the service is unhackable or can support an unspecified number of users.

## Configure a fresh production environment

Use a Linux container host with Docker Compose 2.24.4+ (the production override uses `!override`). Keep production separate from the local demo database. Provision TLS certificates, DNS, an HTTPS scanner gateway, SMTP, monitoring and encrypted backup storage.

```sh
python backend/scripts/init_env.py
```

Edit root `.env` securely:

- `PUBLIC_HOST=security.your-domain.example`
- `TLS_CERTIFICATE_DIRECTORY=/absolute/path/to/certificates` containing `fullchain.pem` and `privkey.pem`.
- `PRODUCTION_GATEWAY_URL=https://your-private-gateway.example` with valid certificate verification and the matching independent signing key.
- `ALLOW_DEMO_SEED=False`, `LOCAL_EAGER=0`, `DB_ENGINE=mysql`.
- Strong generated `SECRET_KEY`, `INTEGRATION_ENCRYPTION_KEY`, `GATEWAY_SIGNING_KEY`, database passwords; use a secret manager for deployment.
- Real SMTP credentials and encrypted SMTP transport. Configure `DEFAULT_FROM_EMAIL` on a verified domain.
- Configure vendor URLs/credentials and target restrictions separately. AI remains disabled until platform policy and tenant consent permit it.

The production override supplies HTTPS cookies, allowed hosts, CSRF origin and production settings. Startup fails for weak/missing keys, SQLite, eager tasks, demo seeding, wildcard hosts, non-HTTPS public origins or a non-HTTPS gateway. Only Nginx exposes public ports. Backend, database, broker and scanner management ports remain private.

```sh
docker compose -f compose.yml -f compose.production.yml config --quiet
docker compose -f compose.yml -f compose.production.yml build
docker compose -f compose.yml -f compose.production.yml up -d --wait
docker compose -f compose.yml -f compose.production.yml exec shield-web python manage.py check --deploy
```

One bootstrap service owns migrations. Create the first operator with `docker compose -f compose.yml -f compose.production.yml exec shield-web python manage.py createsuperuser`. Sign in through the frontend, enroll MFA, and create the first organization through onboarding. Add normal company users from Team & access. For operator access to an existing organization, use `python manage.py platform_operator --help` and the process in `AUTHORIZATION_MODEL.md`; never seed demo accounts in production. Connect and approve integrations only after scope review. The provided HTTP local gateway is for local testing; supply a separately secured HTTPS gateway for live scanning.

## How real traffic is handled

Nginx terminates TLS and limits bursts/uploads. Next.js serves the application. JSON requests go directly to Gunicorn/Django. Sessions and organization records are stored in MySQL; shared Valkey provides rate limits and job queues across API replicas. Long-running scanner/email work goes to worker services. Database indexes support tenant/state/date queries, and list responses are paginated.

Start with measured traffic and monitor API p95 latency, error rate, MySQL connections/slow queries, memory, queue age, worker heartbeat and disk usage. Configure alerts for unavailable dependencies, growing queues and failed backups. Set `WEB_WORKERS`/`WEB_THREADS` according to memory and database connection limits rather than CPU count alone. Each Django thread can hold a database connection.

Example single-host scaling after measurement:

```sh
docker compose -f compose.yml -f compose.production.yml up -d --scale shield-web=3 --scale frontend=2 --scale worker=2
docker compose -f compose.yml -f compose.production.yml exec nginx nginx -s reload
```

Keep one scheduler and one migration/bootstrap owner. Nginx resolves Compose service replicas at start/reload. Ensure shared private-media storage, database and cache remain common to all replicas. No sticky sessions are required. Queue limits protect against unlimited scans, but worker count is not a guarantee of scanner throughput.

For multi-host high availability, use an orchestrator/load balancer, managed or replicated MySQL with tested failover, a production broker service and shared encrypted private storage. Do not independently scale local media directories or duplicate the scheduler. Compose on one server has a single-host failure domain.

## Required live acceptance

These require your real credentials, infrastructure and owned targets:

1. Build/run the complete container stack and execute the MySQL CI job; local validation used SQLite.
2. Verify certificate chain, hostname, secure-cookie behavior, CSRF origin rejection, proxy-IP trust and ingress limits over real HTTPS.
3. Test every enabled scanner/provider with an explicitly authorized target, including timeout, cancellation, retries and failure states.
4. Run realistic authenticated load and soak tests with your target user count, data volume and job workload. Establish p95/error/queue SLOs and capacity from these results.
5. Prove encrypted backup restore and recovery time, including the integration/MFA encryption key and private evidence.
6. Exercise restart, worker loss and dependency outages. Monitor these conditions and document operating ownership.
7. Run an independent security assessment, review tenant authorization and keep dependency/image security updates current.

No live server was deployed, no external scanner credentials were supplied and no real traffic acceptance was completed in the authoring environment. Current validation evidence is in `VALIDATION.md` and `artifacts/`.
