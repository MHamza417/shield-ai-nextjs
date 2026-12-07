# Threat model

| Threat | Implemented control | Residual risk / release gate |
| --- | --- | --- |
| Cross-tenant object access | Scoped querysets, membership checks, serializer tenant-field rejection, tests | Independent penetration test and MySQL concurrency validation |
| Stolen credentials | TOTP, replay prevention, recovery hashing, throttles, revocation | User device compromise; no enterprise SSO or WebAuthn |
| Unauthorized scan | Verified ownership, expiring grant, exact target, permitted profile, active confirmation, kill switches | Vendor policy/egress must also be configured and validated |
| SSRF and rebinding | Public-address validation, mixed-answer rejection, pinned sockets, no redirect following | Operator-approved internal exceptions require careful review |
| Malicious email | Bounded inert MIME parsing, isolated worker, private files, optional AV | Static heuristics do not establish safety; ClamAV unavailable is not clean |
| Engine compromise | Dedicated engines, no app DB credentials, separate control/target networks | Host/container escape; harden Docker hosts and vendor capabilities |
| Secret leakage | Encrypted credentials, read-only secret UI responses, redaction | Master-key compromise and backup access need operational controls |
| Webhook replay | HMAC, timestamp, unique nonce, allowlisted event structure | Key theft; keys require rotation after a suspected leak |
| Awareness misuse | Verified tenant email domain, approved recipients, two-person approval, no password fields | SMTP acceptance is not inbox delivery; no open tracking guarantee |
| AI prompt injection | Disabled by default, scoped evidence, no tool execution, CVE allowlist | Model output remains advisory and redaction cannot prove no sensitive text |
| Forged remediation | Evidence requirements and a fresh matching successful scan | Engine coverage gaps; incomplete scans cannot prove closure |
| Availability loss | Timeouts, bounded work, circuit breaker and task error states | Load/capacity/HA and backup restoration still need production testing |

Test data contains synthetic hostile strings to verify controls. No exploit payload was sent to public infrastructure. Threat modeling is a design review, not certification.
