# DPO Shield AI Security Center — Next.js edition

A Next.js 16.4.3 / React 19.3 / TypeScript interface with the existing Django 5.2.18 LTS security backend. The Django HTML pages, Bootstrap, HTMX and standalone browser scripts have been removed. React components now render every workspace and authentication screen. Next.js still produces HTML, CSS and JavaScript in the browser, as every web framework does.

Django is retained for compatibility with the product's existing authentication, permissions and data. Wazuh integrations use bounded background jobs with paginated imports and saved checkpoints; FastAPI is not required to call Wazuh APIs. See `docs/BACKEND_DECISION.md`.

**Delivery status:** localhost-tested application with production deployment configuration. This is not a guarantee against every vulnerability or proof of capacity on your future server. See `docs/VALIDATION.md` for actual results and `docs/PRODUCTION_DEPLOYMENT.md` for live deployment acceptance requirements. The original product's unimplemented optional features remain documented in `docs/IMPLEMENTATION_STATUS.md`.

## Windows: start here

Install **Python 3.12–3.14** and **Node.js 22 or 24 LTS**. Extract the ZIP into a normal local folder (for example `D:\Projects\ShieldAI_NextJS`).

1. Double-click **`setup_local.cmd`**. The first setup downloads locked dependencies, initializes a local database and builds Next.js.
2. Double-click **`start_local.cmd`** and leave the window open.
3. Open **http://localhost:3000**.
4. Email: **`admin@shield.test`**. Password: the unique **`DEMO_PASSWORD` value in `.env`**, created during setup.
5. Add the displayed MFA secret to Google Authenticator, Microsoft Authenticator or another TOTP app. Enter its code and store the recovery codes securely.

There is no shared hard-coded password. `soc@shield.test`, `it@shield.test`, and `auditor@shield.test` use the same generated local demo password and different organization roles. All require MFA. These are organization users, not platform superusers.

Setup uses `npm.cmd` on Windows and does not require changing PowerShell execution policy. Internet is needed for the first dependency installation. Subsequent local starts use installed dependencies; external scanners, AI and threat feeds require their own configured services/connections. The localhost preview does not start recurring worker schedules or install vendor scanners.

Linux/macOS: `python3 scripts/local.py setup`, then `python3 scripts/local.py start`.

## Folder structure

| Folder | Responsibility |
| --- | --- |
| `frontend/` | Next.js App Router, React/TypeScript screens, styles, same-origin local API proxy |
| `backend/` | Django JSON APIs, authentication, permissions, services, workers, integrations and tests |
| `database/` | Local database and gateway state created at runtime; persistence guide |
| `infrastructure/` | Nginx configuration, optional vendor gateway networking |
| `scripts/` | Cross-platform setup/start, browser tests, packaging and integration preparation |
| `docs/` | Setup, architecture, deployment, security and vendor guides |
| `artifacts/` | Current validation evidence; no secrets or test database |

Django migrations remain beside their apps under `backend/apps/*/migrations/`, preserving existing database ownership and table names. MySQL remains the production database; there is no forced database-provider switch.

## Main functionality

MFA and recovery codes; session/token revocation; organization-scoped access; assets and verified scan authorization; safe assessment profiles and passive schedules; findings and remediation; incidents and timelines; static phishing analysis and private quarantine; awareness campaigns; endpoint/SOC views; web/email posture; compliance evidence; PDF/CSV/XLSX reports; optional AI; integration approval; team roles; audit trail; notifications; search and tenant settings.

Only assess assets you own or have explicit permission to test. Creating an asset does not authorize scans. Live vendor integrations require separately deployed scanners, credentials and approved scope. Disabled or unavailable integrations never return pretend successful scans.

## Docker local stack

Use a separate fresh extraction from native mode:

```sh
python backend/scripts/init_env.py
docker compose -f compose.yml up -d --build
```

Open http://localhost:3000. Add `-f compose.security.yml --profile lab --profile security --profile antivirus` only when you need the optional lab/scanner services and have sufficient resources. Do not run the native stack on the same ports simultaneously.

## Tests

```sh
cd backend
python -m pip install -r requirements/dev.txt
pytest -q
ruff check .
python manage.py check
python manage.py makemigrations --check --dry-run
cd ../frontend
npm ci
npm run build
npm run typecheck
npm audit --omit=dev
cd ..
python -m playwright install chromium
python scripts/browser_smoke.py
```

The browser test starts isolated local services and temporary data, exercises the real production Next.js build, and writes `artifacts/browser-results.json`. See `docs/VALIDATION.md` for scope and limits.

For a live server, follow `docs/PRODUCTION_DEPLOYMENT.md`; do not publish Django's development server or the SQLite preview database.
