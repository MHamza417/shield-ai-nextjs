# Permissioned local lab acceptance

Start the Docker lab per DOCKER.md, then enroll the demo owner in MFA. The seed contains private Juice Shop and WebGoat proxy targets, a synthetic email-domain fixture and labeled example findings. Demo data is not evidence of a scanner run; integrations start NOT_CONFIGURED.

1. Check `/healthz`, `/readyz`, bootstrap logs and persistent database/worker health. Verify no MySQL/Valkey/ZAP/target ports are published. Only loopback 3000 and 8025 should be present for the base lab.
2. Open the Juice Shop asset, inspect verification evidence, exact target and profile grant. Reauthorize if the seven-day demo grant expired. Submit the `passive` profile. Confirm a new real ScanJob, actual header observations, source and timestamps.
3. Start the `security` profile. Create a platform superuser, attach to the demo org with `platform_operator`, enroll MFA, configure/approve ZAP, then run `web-dast-safe`. Inspect ZAP task ID, rate/budget result and imported findings. Missing keys or unavailable engines must fail explicitly.
4. Revoke a grant while work is queued/running. Check the job stops/cancels, its scope is not reused and the remote engine actually stops. Try an unauthorized, expired and production-blocked profile and verify rejection.
5. Try off-path requests against the lab proxy, redirect/off-scope targets and metadata/private DNS inputs through the application tests. Do not expose intentionally vulnerable apps publicly or test unrelated systems.
6. Upload `tests/fixtures/sample.eml`, review inert analysis, export a report and verify PDF/CSV/Excel contents. If ClamAV is started, use an approved benign antivirus test fixture locally and verify explicit detection; do not upload malware to this workspace.
7. Restart services without deleting volumes and verify data/session behavior. Run the MySQL test suite and record the full integration acceptance outcome.

The executed build tests used an owned loopback HTTP fixture and the real signed gateway, not a Docker ZAP/Greenbone run. Live stack acceptance remains outstanding. Use `scripts/browser_smoke.py` only on a local SQLite demo: it creates synthetic email/report evidence and tests login/MFA, UI, search, exports and mobile navigation. Install `playwright` and its supported Chromium first. The included screenshot is a real demo UI capture, not a simulated scan result.
