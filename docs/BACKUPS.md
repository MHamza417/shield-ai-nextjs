# Backups and restoration

Back up the application database, private media, configuration/encryption key versions and vendor engine data. A database dump without the matching Fernet key cannot recover integration/TOTP secrets. Conversely, an exposed key plus database compromises those secrets. Encrypt backups, restrict retrieval and keep an independent copy with a tested retention policy. Audit/report retention is distinct from transient email retention.

Example database export from the development Compose stack, using the host's configured `age` encryption recipient:

```sh
umask 077
docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_PASSWORD" exec mysqldump -u "$MYSQL_USER" --single-transaction --no-tablespaces --set-gtid-purged=OFF "$MYSQL_DATABASE"' | age -r "$BACKUP_RECIPIENT" -o shield-database.sql.age
docker compose exec -T shield-web tar -C /app -czf - private_media | age -r "$BACKUP_RECIPIENT" -o shield-private-media.tar.gz.age
```

Provision and verify encryption tooling/recipient first; check every pipeline exit status (`set -o pipefail` in Bash) and ensure output is nonempty and decryptable in the controlled restore environment. Pause ingestion for a consistent database/media checkpoint or use coordinated snapshots. Do not print secrets in terminal logs or bundle decrypted backups in support archives. Application signing keys and encryption keys need an encrypted secret-manager export under a separate access policy.

Restore into an isolated staging environment of the same application/schema version. Keep workers, outbound SMTP, AI and scanner egress disabled. Import the dump into an empty compatible database; restore media ownership to UID 10001; provide the matching encryption key. Start web only, enable the global/org scan kill switches and review queued jobs before starting workers. Rotate environment-specific authentication/signing credentials where appropriate, preserving the key needed to decrypt migrated ciphertext until it is safely re-encrypted.

Check account/MFA access, tenant counts, representative asset/finding/report checksums, quarantine file hashes, migration state and audit chronology. Exercise a harmless owned test assessment only after reviewed reauthorization. Record measured restoration time and data loss window; choose RPO/RTO from business needs. No restore drill or automatic encrypted backup job was executed in this build.

Wazuh indexer snapshots and Greenbone's PostgreSQL/feed/task backup procedures are separate vendor responsibilities. A copy of Shield's normalized references does not recreate the external log store. Use the corresponding vendor version's documented backup/restore procedure.
