# Scan safety

| Profile slug | Engine | Behavior |
| --- | --- | --- |
| passive | BUILTIN | One HTTP response plus certificate/header/cookie observations; no redirects/crawl |
| safe-infrastructure | GREENBONE | Explicit IP/CIDR and operator-reviewed non-destructive engine policy |
| authenticated-audit | GREENBONE | Approved SSH credential reference; UTC maintenance hours 01, 02, 03 |
| web-dast-safe | ZAP | Bounded crawler with passive analysis; still sends requests |
| lab-staging-dast | ZAP | Explicit active confirmation; staging/lab only; reviewed rule IDs |
| custom-enterprise | GREENBONE | Disabled until platform review |

`passive` means no active vulnerability payloads; it does not mean zero network traffic. All scans need a verified asset and unexpired grant matching the exact profile and target. Queuing, worker execution and polling each re-check authorization. Required checks include enabled profile, asset environment, active consent, enhanced CIDR approval, UTC maintenance window, plan quota, global/org kill switches and timeout.

The local ZAP proxy enforces exact upstream/path, supported methods, one concurrent request, explicit deadline, a hard request ceiling and rate. Denied requests mark coverage incomplete; an incomplete result cannot verify a fix. Retry does not reset a job's budget. It rejects arbitrary proxy URLs, CONNECT, path traversal and off-path requests. A rate-limited scan may finish with incomplete coverage; inspect its summary rather than treating it as clean.

External Greenbone/Tenable/Burp engines must have equivalent target-only firewall and engine-policy limits installed by the operator. `egress_enforced: true` records an operator assertion, not automatic proof. Only set it after validating the network. Dedicated scanner instances are required for separate tenants, except appropriately scoped Wazuh groups/API identities. A process-level error or cancellation request does not prove the remote scanner stopped; verify engine state during an incident.

No destructive exploit chains, password attacks, persistence, lateral movement, credential capture or arbitrary auto-remediation are provided. Lab apps are intentionally vulnerable and have no public ports. Never reuse lab policies on production without a separate approval and validation.
