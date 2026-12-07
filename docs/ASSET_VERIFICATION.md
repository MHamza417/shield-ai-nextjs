# Asset verification

Create an asset with type, target, environment and criticality. The asset detail page exposes a unique challenge and permitted verification methods. Choose an exact URL or host/IP; changing scope requires a new reviewed grant. Verification is distinct from permission to scan.

- DNS: publish the displayed TXT token at the displayed challenge name. The service compares the exact token, not a substring.
- HTTP: publish the expected value at the displayed well-known location. Fetch uses public-address checks, pinned DNS, bounded response size and no redirect following.
- Agent: connect a scoped Wazuh endpoint and verify the matching enrolled asset evidence.
- Manual enterprise/CLOUD evidence: an organization-scoped platform superuser records explicit authorization evidence. Automatic cloud OAuth ownership verification is not implemented.

After verification, select allowed scan profiles, evidence and expiry on the asset page. IP ranges need enhanced approval; production permits only centrally approved profiles. A grant does not authorize every related hostname, redirect destination, subdomain or network range. Verify each scope independently.

The demo seed is a development-only fixture for local targets; its grants expire after seven days and are not auto-renewed on reseeding. It never proves ownership of a public asset. Revoke from the asset page to stop future work and request cancellation of running scans. Findings remain evidence after revocation.
