# Changes in this edition

- Moved Django, integrations, domain logic, fixtures and tests into `backend/`; created a real Next.js App Router frontend in `frontend/`.
- Replaced Django HTML/Bootstrap/HTMX UI with React/TypeScript components for all implemented screens, including authentication, MFA and password flows. No iframe, injected legacy HTML or parallel legacy UI is shipped.
- Preserved the existing database models/migrations, service operations and `/api/v1/` API. Added a JSON presentation boundary and restricted same-origin proxy for browser requests.
- Added per-model field allowlists, searchable paginated choice endpoints, bounded list responses, shared-cache browser rate limits, password-reset throttling and MFA enforcement on password changes.
- Kept CSRF and HttpOnly/SameSite session cookies; added nonce-based frontend CSP and retained backend permission checks on every operation.
- Added eight database indexes for tenant/state/date queries, reduced repeated dashboard/date and navigation permission queries, and avoided writing the organization selection into the session on every request.
- Kept Django for its established authentication, tenant permissions and data model; see `BACKEND_DECISION.md`. Added background Wazuh event pagination, durable window checkpoints, idempotent batch imports, tenant worker locking and visible sync status. Incomplete provider results no longer silently succeed.
- Added separate Next.js/Django container builds, TLS ingress routing, a production override that fails closed on insecure settings, shared queue/storage guidance, a singleton migration owner, and current CI paths.
- Added cross-platform native setup/start launchers and runtime dependency locks. Unique local passwords/secrets are generated during setup; none are included in this archive.
- Added migration-specific security regression tests and real-browser workflow tests with isolated synthetic data. Current results are in `VALIDATION.md`.

## Existing installations

Back up the existing database, private files and encryption/signing keys first. Keep the original `.env` values when moving existing data; changing the encryption key will make stored MFA/integration secrets unreadable. Place configuration at the new project root, change the browser origin to the intended Next.js origin, preserve database connection settings, and run `python backend/manage.py migrate` in a controlled maintenance window. Do not run demo seeding against a real tenant database.

The migration does not rename existing application tables or discard existing records. Added indexes can take time on a large MySQL database; measure migration duration in staging and plan a maintenance window if needed. Rebuild the frontend and replace web/worker containers only after the migration succeeds. Retain a tested rollback/restore checkpoint.
