# Architecture

Browsers load React screens from Next.js and call same-origin `/api/ui/...` JSON endpoints. Native preview uses a restricted Next.js server proxy; production Nginx strips `/api/ui/` and forwards directly to Django. Existing `/api/v1/` integration endpoints remain supported. Redirects from the browser API use a JSON contract and preserve session/CSRF cookies.

Django owns authentication, MFA, sessions, roles, validation, tenant boundaries and all business operations. No security decision depends on hiding a React control. The `backend/apps/dashboard/presentation.py` boundary explicitly lists allowed fields and rejects unknown model types. Sensitive values such as password hashes, integration secrets, API-token digests and session identifiers never enter the JSON view payload. Forms return data/validation schemas; React renders them as elements, never as injected HTML.

Production components:

- TLS ingress: Nginx, size/time limits, request budgets, redacted token-bearing request paths.
- Frontend: independently replaceable Next.js Node processes; no user tokens in localStorage.
- API: Gunicorn with bounded worker/thread counts, graceful shutdown and recycling.
- Database: MySQL with persistent storage, organization-oriented indexes and migration ownership in one bootstrap service.
- Shared cache/broker: Valkey, consistent rate limits across workers, durable AOF queue storage and no-eviction policy.
- Background work: separate general and email-analysis Celery workers. The scheduler is a singleton; tasks remain bounded and scan execution rechecks authorization.
- Scanner gateway: separately authenticated signed requests, restricted target policy and isolated scanner networks. Production requires HTTPS to the gateway.
- Private evidence: shared persistent storage accessible only through permission-checked backend routes. It must also be shared if processes are spread across hosts.

Stateless frontend/API replicas can be scaled behind the ingress. Database, queue and private storage are stateful services requiring their own capacity, backup and availability design. Docker Compose describes a single-host deployment and is not automatic multi-host high availability. See production guidance for scaling and launch validation.
