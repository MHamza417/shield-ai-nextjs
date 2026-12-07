# Implementation status

**Product specification coverage: partially complete.** This edition migrates the implemented UI to Next.js and preserves the existing services. The original 122-section aspirational specification includes additional product features outside this migration. Those are listed below so they are not mistaken for working integrations. Current migration and security validation is recorded in `VALIDATION.md`.

| Area | Delivered | Remaining / acceptance gap |
| --- | --- | --- |
| Identity, tenancy, RBAC | UUID/email users, mandatory TOTP, recovery, scoped roles, hashed expiring tokens, revocation, isolation tests | SSO/WebAuthn, invitation email, enterprise identity lifecycle |
| Assets and consent | Inventory, DNS/HTTP/agent/manual evidence, exact expiring grants, kill switches and quotas | Automated cloud-account ownership, full cloud discovery |
| Assessment orchestration | Six profiles, worker/polling, cancel, passive schedules, signed gateway, real built-in HTTP scanner | Full vendor runtime acceptance and distributed deployment/load testing |
| Local lab | Complete app Compose, isolated targets, ZAP budget proxy, optional ClamAV, vendor-stack preparation | Docker build/run unavailable; actual MySQL/Valkey/scanner lab not executed |
| Findings and incidents | Dedup, deterministic risk, evidence lifecycle, fresh-scan closure, risk acceptance, remediation tasks, incident timeline | Advanced SLA escalation/ticket sync and exhaustive cross-engine mapping |
| Phishing | Safe .eml parsing, quarantine, optional AV/YARA, analyst verdict, same-tenant approved campaigns, IMAPS command | Live AV/SMTP acceptance, mailbox OAuth, dynamic sandbox, bounce handling |
| Monitoring | Authorized HTTP uptime/TLS/headers; DNS email posture | CT/typosquat watchers, credential-leak/exposure feeds and full TLS protocol analysis |
| Threat intelligence | CISA KEV, EPSS and relevant-CVE NVD enrichment services | Live recurring ingestion acceptance, full NVD mirror, durable event/feed gap recovery |
| Wazuh | Scoped agents, selected inventory and normalized indexer event references | Vendor deployment, full FIM/SCA drill-down, endpoint provisioning and event cursor pagination |
| Greenbone, ZAP | Real management API/GMP lifecycle and normalized results | Live engine tests; external policy limits/network verification |
| Tenable, Burp DAST | Real optional API connectors requiring approved policy and license | Licensed live acceptance and API-version compatibility |
| AI | Default-off OpenAI/Ollama explanation abstraction, scoped/redacted evidence, metadata, no tools | Provider execution/output-quality acceptance; redaction is best-effort |
| Compliance and policy | Evidence assessments and 12 original sample control summaries | Complete standards mappings, policy-document/acknowledgment workflows, certification |
| UI and reports | Working responsive pages/search, team controls, ten report types, PDF/CSV/Excel, labeled demo data | Full accessibility audit; historical month reconstruction and full score-dimension trend analytics |
| API/webhooks | Scoped DRF API, bearer/MFA auth, OpenAPI, signed inbound telemetry/replay protection | Outbound webhook delivery and Jira/ServiceNow/GitHub ticketing |
| Operations | Secure settings, logging, health, retention command, deploy/backup docs and CI workflow | Real CI run, restores, HA/load/soak, container advisory review, immutable image and hash locks |

HIBP, VirusTotal, Censys, Shodan and ticketing are not functional integrations in this release. Reserved environment/model names are extension points; unsupported types are excluded from new-integration UI and rejected by the service. They must not be advertised as working merely because a key field exists.

Reports are point-in-time snapshots with checksums. MONTHLY does not reconstruct a complete historical month. Findings exports cap rows at 5,000 and some report sections at 200; inspect these bounds for large tenants. The posture formula is coverage-aware but does not implement every proposed multidimensional score. Dashboard activity uses real rows, including clearly labeled synthetic demo observations.

Priorities to reach release acceptance: (1) run the CI/MySQL/container gates on a Docker-capable machine; (2) exercise actual ZAP/Greenbone/Wazuh/ClamAV on owned lab targets; (3) test cancellation, network boundaries, restoration, load and tenant isolation independently; (4) implement the remaining agreed product modules; (5) complete operational/licensing review and deploy a separately secured production environment.
