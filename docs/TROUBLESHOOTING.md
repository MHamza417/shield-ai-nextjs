# Troubleshooting

- **Next.js cannot reach the backend:** keep the start window open; check backend startup errors. Native ports are 3000 (browser), 8000 (Django) and 8090 (gateway). Use only `http://localhost:3000` in your browser.
- **Origin rejected / expired token:** open the canonical browser address, refresh and retry. `.env` must include the exact browser origin in `CSRF_TRUSTED_ORIGINS`. Never disable CSRF to resolve an origin mismatch.
- **Incorrect credentials:** use `admin@shield.test` and `DEMO_PASSWORD` from the root `.env`. Re-seeding preserves existing passwords. For an existing account run `.venv\Scripts\python.exe backend\manage.py changepassword admin@shield.test` on Windows. Password changes revoke existing sessions/tokens. They do not reset MFA.
- **MFA code rejected:** check your phone's time synchronization, use a fresh code, or use one unused recovery code. A used code cannot be replayed. Contact an authorized operator if recovery codes are lost.
- **npm blocked by PowerShell:** run the supplied `.cmd` files; they use `npm.cmd`. No execution-policy change is required.
- **Dependency download or certificate error:** setup requires internet. Use a trusted network or the correct organization-issued certificate chain. Do not turn off TLS verification. Restart setup after resolving the connection; existing `.env` and database are preserved.
- **Docker will not start:** inspect `docker compose config --quiet` and service logs. The supplied production override requires modern Compose support for `!override`. Do not erase volumes without backups.
- **Scanners/AI unavailable:** they require their own configured services, credentials, scope/approval and consent. Local native preview does not install external scanners or run recurring schedules.
- **A port is occupied:** stop the other local installation before starting this one. Keep development and production environments separate.
