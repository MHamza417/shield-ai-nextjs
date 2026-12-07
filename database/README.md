# Database and persistence

- Local setup creates `dev.sqlite3` here. It is a convenience preview database, not a production traffic database.
- Production uses MySQL 8.4 through `compose.yml`, with persistent `mysql_data` storage. Do not publish port 3306.
- Schema migrations live under `backend/apps/*/migrations/`; Django requires migrations beside their owning apps. Existing migrations and table names are preserved.
- Quarantined attachments use private persistent storage shared by backend and analysis workers. They are served only through permission-checked download routes.
- Run migrations once via the bootstrap service before replacing web/worker replicas. Back up the database, encrypted private evidence, and encryption key before migrations.
- Never put database files, gateway state, `.env`, or backup contents in a source archive.
- See `docs/BACKUPS.md` for backup and restore procedures. Validate a restore on a separate staging environment before launch.
