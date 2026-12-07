# Database and migrations

MySQL 8.4.12 with InnoDB, utf8mb4 and strict mode is the selected deployment database. Django uses PyMySQL 1.2.3. A one-shot bootstrap service owns migrations; web and worker replicas wait for it. `python backend/manage.py makemigrations --check --dry-run` should report no changes before deployment. SQLite is used by native preview and the executed test suite; MySQL migrations/concurrency remain an acceptance gate.

Most resources inherit a UUID identity, organization FK, timestamps and organization-aware manager. Domains include memberships, assets, verifications, authorizations, profiles, jobs/schedules, CVEs/findings/history, remediation, events/endpoints, incidents/timeline, email/quarantine/campaigns, compliance evidence, reports, audit and AI metadata. CVE records and operator-owned scan profiles are shared reference data; tenant evidence is scoped.

Unique constraints prevent repeated organization/asset/finding fingerprints and duplicate scoped external endpoint identities. JSON fields retain bounded summaries, not an unbounded log lake. Wazuh holds raw event history. Sensitive integration and TOTP fields contain ciphertext; API/recovery values are hashed. Encryption-key loss prevents recovery even if the database is intact.

Run `python backend/manage.py migrate`, then `python backend/manage.py bootstrap`. Never change an applied migration in place after deployment; add a migration and test against a backup restore. Back up schema and data before releases. Indexes target organization/state/time and fingerprint lookups; measure query plans and lock behavior with the production workload before claiming capacity.

Retention: `python backend/manage.py purge_retained` previews eligible counts; `--apply` removes expired private email content/attachments and selected monitoring/telemetry/read-notification/nonce data using tenant retention days. Durable findings, reports, grants, audit and incidents are retained. Schedule this command operationally; it is not automatically a legal-retention policy.
