# Backend framework decision

This edition keeps Django 5.2 LTS and moves the browser interface to Next.js. Wazuh exposes HTTP APIs, so using Wazuh does not require FastAPI. The existing Django authentication, MFA, organization permissions, database migrations, domain services and Celery tasks are retained and covered by regression tests.

Rewriting those working controls in another framework would add migration risk without demonstrating a capacity benefit for this product. Slow Wazuh event ingestion belongs in bounded background jobs with durable checkpoints, timeouts, tenant scope, idempotent writes and monitoring. Those behaviors matter more here than changing the web framework.

FastAPI can be appropriate for a separately measured need for many concurrent asynchronous requests, but a future service split should follow profiling and clear service boundaries. Neither framework guarantees that an application cannot crash or be compromised. Production acceptance still requires the actual database, queues, HTTPS gateway, vendor credentials, backups and representative traffic tests described in `PRODUCTION_DEPLOYMENT.md`.

References:

- Wazuh server API: https://documentation.wazuh.com/current/user-manual/api/index.html
- Wazuh indexer API: https://documentation.wazuh.com/current/user-manual/indexer-api/index.html
- Django asynchronous support: https://docs.djangoproject.com/en/5.2/topics/async/
- FastAPI concurrency: https://fastapi.tiangolo.com/async/
