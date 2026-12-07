# Validation report — Next.js migration

Final validation date: 24 October 2026 (Asia/Karachi). Validation was executed on this updated source, not copied from the original archive.

## Results

| Check | Observed result |
| --- | --- |
| Backend domain, service, API and security regression suite | 159 passed |
| Next.js production build | Passed |
| Fresh ZIP installation and supplied localhost launchers | Passed; Next.js assets, login API, Django database/cache readiness and gateway all returned HTTP 200 |
| TypeScript strict compilation | Passed |
| Frontend formatting check | Passed |
| Django system check | Passed |
| Production configuration check (`check --deploy --fail-level WARNING`) | Passed with generated test secrets and HTTPS settings |
| Insecure production configuration | Demo-enabled production settings rejected |
| Migration drift | No missing model migrations |
| OpenAPI schema validation | Passed |
| Ruff static checks | Passed |
| Bandit application scan | 0 findings |
| npm runtime and development dependency audit | 0 known vulnerabilities reported |
| Python runtime dependency audit | 0 known vulnerabilities reported |
| Compose configuration validation | Passed for local, optional security profiles and production using Compose 2.39.0; no running Docker stack |
| Chromium UI tests | Passed; desktop 1440px and mobile 390px |
| Modest concurrent local HTTP smoke test | 100 authenticated reads, concurrency 10, 0 errors |

Exact output and current counts are in `artifacts/`. `browser-results.json` includes timings from the local run. These timings are not a forecast for a different server, database size, geographic region or scanner workload.

`fresh-archive-setup.json` records a separate clean extraction with a new virtual environment, locked dependency installation, database migration/seed, frontend build and the supplied setup/start scripts. No generated credentials, local databases, dependency directories or build caches are included in the delivery ZIP.

## Browser coverage

The browser tests run the built Next.js application and a real local Django server against a new isolated database. They cover password login; first-use MFA enrollment; recovery-code display; all 20 principal workspace/account routes; searchable tenant-scoped form choices; finding assignment; an unsent awareness campaign draft; asset creation; incident creation/timeline update; private EML upload and static analysis; analyst verdict; report generation/PDF download; mobile navigation; logout; recovery-code sign-in; and concurrent authenticated reads. No uncaught browser JavaScript errors were observed.

Stored attack-like text was submitted through the browser and confirmed to render as inert text rather than execute. No third-party system was scanned and no campaign email was sent during this run. Original tests also validate PDF/CSV/Excel output, gateway signing, scan safety and report access rules.

Wazuh tests use controlled provider fixtures and cover more than 500 alerts, index-aware deduplication, tenant isolation, bounded database queries, failed-page replay, preserved backlog checkpoints, overlapping-worker rejection, revoked approvals, and incomplete indexer responses. They do not constitute a live Wazuh integration acceptance test.

## Security coverage

Tests exercise cross-tenant object access, role restrictions, MFA enforcement and replay protection, one-use recovery codes, revoked sessions and memberships, CSRF including untrusted origins, rate limits, malicious SQL-like search input, upload extension/content/size controls, quarantine traversal, private downloads, webhook signatures/replay, secret encryption, API-token scope/expiry, production fail-closed settings, and sensitive-field exclusion from JSON. React does not inject untrusted HTML. Dependency/static scans complement these tests and do not prove the absence of all vulnerabilities.

## Not executed in this environment

Docker daemon/build/start, the actual MySQL/Valkey production services, multi-host failover, real certificate/DNS/SMTP operation, live Wazuh/Greenbone/ZAP/Tenable/Burp integrations, restore drills, sustained high-volume traffic and an independent penetration test were not run. The CI workflow includes MySQL, container and browser jobs, but including that workflow is not evidence that a hosted CI run passed.

The final tested runtime was Python 3.12.14 and Node.js 24.22.1 with Next.js 16.4.3. Earlier migration checks also ran on Node.js 24.19.0. Python 3.14 container/CI configuration is provided but was not executed in this run. Windows launchers were written for Windows and their shared Python runner was exercised on Linux; no Windows desktop was available.

The archive is locally testable and includes production deployment configuration. Live release remains conditional on the explicit acceptance checks in `PRODUCTION_DEPLOYMENT.md` and the original feature boundaries in `IMPLEMENTATION_STATUS.md`.
