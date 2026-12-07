# Security model

Trust boundaries are the browser, application, untrusted email analysis, scanner gateway, vendor engine, target network and external AI provider. Application authorization is always scoped to an active organization membership; a global superuser must still be explicitly attached to a tenant before using its workflows.

Passwords use Django's password hashing and validation. TOTP secrets and integration credentials are encrypted with Fernet under a separate environment key. TOTP replay is prevented by a stored time step; recovery codes are one-use hashes. Login/MFA attempt throttles use a shared production cache. Session and API access require MFA; API tokens are random, stored as hashes, scoped to a tenant, expire after one hour and can be revoked. Password changes and account deactivation revoke sessions/tokens. Role changes revoke affected access and cancel unauthorized running work.

Tenant-scoped querysets and service lookups protect object access, foreign-key mutations and reports. Role-specific navigation is a usability feature; server-side checks are the security control. Extra permissions attach to a membership, not to a global role. CSRF applies to session mutations; API bearer clients use the authorization header.

Uploads are bounded .eml messages. Originals and attachments use generated private paths with restrictive permissions. Email HTML is converted to inert text; links are shown, never automatically visited. Antivirus status is explicit and is not inferred from successful parsing. No quarantine directory is exposed by Nginx or WhiteNoise.

Production settings enforce HTTPS, secure cookies, HSTS, explicit hosts and strong keys. CSP permits only local scripts/styles and disallows embedded objects/frames. Requests and training tokens are redacted from structured logs. Audit rows are append-only through application APIs; they are **not cryptographically immutable against a database administrator**. Export to an independently controlled retention system for stronger evidence integrity.

Defense-in-depth limits include request sizes, query pagination, conservative worker concurrency, bounded gateway operations and non-root application containers with dropped capabilities. No `eval`, shell execution, arbitrary command agent or automated exploitation workflow is exposed by the application.

Residual risks: production MySQL transaction behavior and Docker topology have not been exercised here; a compromised worker with gateway signing material can act within gateway/network constraints; optional AI redaction is best-effort; vendor engines require patching and physical network isolation; dependency audits only cover known advisories at their execution time. See THREAT_MODEL.md and VALIDATION.md.
