# Optional Burp Suite DAST connector

Requires a licensed Burp DAST/Enterprise instance with GraphQL API access. This is not an automation wrapper around a desktop Burp Professional license. No commercial code or executable is included. Live schema/permission acceptance remains outstanding.

Configure the instance base HTTPS endpoint and encrypted `api_key`. Config uses `site_map` (exact approved URL → real site ID), `safe_scan_configuration_ids` (real reviewed configuration IDs), `license_confirmed:true` and `egress_enforced:true`. The connector re-reads the site and requires included scope to equal the one authorized URL before creating a schedule item. It uses `create_schedule_item`, polls the resulting scan, cancels a running scan or removes an unstarted schedule, and imports issue evidence.

A platform operator must approve the origin and a dedicated BURP ScanProfile after reviewing API schema/version, scan configuration and network egress. No seeded profile starts a commercial scan. Use a test site you own, validate the full create/status/cancel/import lifecycle, then test grant revocation before release.

GraphQL errors are surfaced as failed integration/job states with a schema/permissions/license explanation. Any edition/version mismatch must be resolved against the licensed instance documentation; never report a connected or completed scan without a real response.

Official API reference: https://portswigger.net/burp/documentation/dast/graphql-api .
