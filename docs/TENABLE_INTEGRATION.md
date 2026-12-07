# Optional Tenable VM / Nessus connector

The connector is opt-in and requires a valid licensed product/API entitlement. No commercial binaries or keys are included. Implemented methods create a scan from an approved policy/template, launch, poll, stop and normalize findings. Runtime compatibility, quotas and current tenant API permissions require live acceptance; none was performed here.

Approve an HTTPS management origin. Credentials JSON uses `access_key`, `secret_key`. Config requires `product_type` (`tenable_io` or `nessus`), exact `approved_targets`, `safe_template_uuid`, numeric `safe_policy_id`, `license_confirmed:true`, and `egress_enforced:true`. These are operator-reviewed values obtained from the licensed engine. A successful `/server/status` response confirms connectivity, not licensed scan rights.

Create a dedicated disabled-by-default central ScanProfile with engine TENABLE only after reviewing product-specific policy limits, ports, credentials, rates, maintenance windows and cancellation. Enable it and grant exact targets to the tenant after testing. The six initial profiles do not silently select a commercial engine. Setting `.env` key values alone does not enable an integration or create a scan policy.

Tenable product editions differ; unsupported API operations fail with an explicit connector error. Do not bypass license restrictions or substitute simulated results. Verify export/result completeness and duplicate normalization with the actual licensed tenant before use.

Official API reference: https://developer.tenable.com/reference/ .
