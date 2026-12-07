# ZAP integration

The connector uses the real ZAP API: authenticated health, dedicated sessions, protected mode, exact-origin/path context, bounded spider/passive evaluation, reviewed active rule IDs, status, stop and alert normalization. A single dedicated engine must not serve concurrent tenants. **Live ZAP acceptance was not run here.**

```sh
docker compose -f compose.yml -f compose.security.yml --profile lab --profile security up -d --build
```

There is no published ZAP management port. The engine is attached only to the internal control network. The budgeted lab proxy is its only target path. In Shield configure ZAP endpoint `http://zaproxy:8080`, encrypted credentials `{"api_key":"<your generated ZAP_API_KEY>"}`, and config `{"egress_enforced":true}` only for this reviewed isolated lab topology. Approve the endpoint as an organization-scoped platform superuser, then test health. `.env` alone does not create or approve the application integration.

The demo targets are `http://lab-proxy:3000/` and `http://lab-proxy:8080/WebGoat/`. Authorize the exact target and choose `web-dast-safe` first. Explicit active testing uses `lab-staging-dast`, cannot run on production, and needs confirmation. Review installed rule IDs against the selected ZAP version: the seeded active list is conservative and does not promise comprehensive detection. Unsupported rules must produce a visible failed assessment rather than fabricated findings.

The proxy enforces one concurrent request, request budget, rate, deadline, methods and path; blocks become incomplete coverage. ZAP's own crawler/request bounds are additional controls. The local proxy is HTTP-only and not a general production outbound proxy. To assess another authorized target, deploy a separately reviewed network/policy and update explicit allowlists; do not attach ZAP directly to unrestricted egress.

Validate a real scan, results, out-of-scope blocking, revocation, timeout and engine cancellation before release. A completed scanner run with coverage restrictions does not establish that an application is safe.

Official references: https://www.zaproxy.org/docs/docker/ and https://www.zaproxy.org/docs/api/ .
