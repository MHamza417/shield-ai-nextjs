# Versions and dependency evidence

Final validation: 24 October 2026 (Asia/Karachi).

| Component | Selected version / evidence |
| --- | --- |
| Next.js | 16.4.3, installed from npm, production build tested |
| React / React DOM | 19.3.0, npm lockfile |
| TypeScript | Exact installed resolution in `frontend/package-lock.json` |
| Node.js | 24.22.1 in final local build/browser validation; 24.19.0 in earlier checks and container declaration |
| Python | 3.12.14 used for this run; 3.14 container/CI path supplied, not executed locally |
| Django | 5.2.18 LTS, retained current security release |
| MySQL / Valkey | 8.4.12 / 9.0.6 image declarations; images not executed here |

`backend/requirements/base.txt` pins direct runtime packages. `runtime-lock.txt` and `runtime-lock-py314.txt` resolve their transitive runtime dependencies for Python 3.12 and 3.14. Development tools are listed separately in `dev.txt`; obsolete snapshots containing development packages have been removed from runtime setup. `frontend/package-lock.json` pins the frontend dependency graph with npm integrity metadata. Container image tags should be pinned to reviewed digests in your deployment pipeline.

Primary release references consulted:

- https://nextjs.org/blog/nextjs-security-update-october-14-2026
- https://www.djangoproject.com/weblog/2026/oct/06/security-releases/

Dependency scans in `artifacts/npm-audit.json` and `artifacts/pip-audit.json` record this run. Zero findings means no known advisory was reported by those databases at the time, not that all vulnerabilities are impossible. Re-run audits before deployment and after dependency changes.
