# Wazuh integration

Implemented: authenticated Wazuh API health, group-scoped agents, OS/hardware/package/SCA inventory, indexer query scoped to approved agent IDs, normalized endpoint/event references. Shield does not replace the Wazuh manager or indexer. **Live Wazuh acceptance has not been run.**

Prepare the supported vendor stack, with development dependencies installed:

```sh
python backend/scripts/init_env.py
python scripts/prepare_security.py wazuh
cd .vendor/wazuh/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

The preparation tool checks out Wazuh Docker `v4.14.8`, generates unique API/indexer/dashboard credentials, modifies local configuration, and restricts published vendor ports to loopback (dashboard 9443). It never starts a stack or enrolls an endpoint. Review the generated configuration and vendor prerequisites, including memory and `vm.max_map_count`, before starting. Do not reuse the generated administrative identity for long-lived multi-tenant operation: create a least-privilege API/indexer identity scoped to the relevant group/index query.

Deploy the vendor-network gateway override only after the vendor networks/volumes exist; see `infrastructure/gateway-vendor.example.yml`. Keep the generated CA files readable by the non-root gateway. In Integration setup use endpoint `https://wazuh.manager:55000`, encrypted credentials `username`, `password`, `indexer_username`, `indexer_password`, and config `{"group":"your-tenant-group","indexer_endpoint":"https://wazuh.indexer:9200","ca_file":"/app/certs/root-ca.pem"}`. The origins must be approved in both app and gateway settings. TLS remains verified; do not disable verification to fix certificates.

A scoped platform superuser approves the integration, then run Test connection and Sync Wazuh. Enroll only a VM you own using the vendor's generated agent configuration; assign it to the approved group. The exact endpoint identity must match the asset verification. Verify health, agent state, inventory and a harmless local test alert before release.

Event synchronization runs in Celery, separately for each approved tenant integration. Indexer alerts are read in 500-event scroll pages and inserted in database batches. Daily index names are part of event identity, retries are idempotent, and overlapping workers share an integration lock. The durable `events_synced_until` checkpoint advances only after a complete five-minute window. A failed request, partial shard response, timeout or worker loss leaves that window available for replay. Completed earlier windows are retained during outage recovery. Scroll contexts are explicitly closed and expire after two minutes if cleanup is unavailable.

The initial horizon starts ten minutes before the first attempt. Queries overlap the checkpoint by two minutes and lag current time by one minute to accommodate indexing delay. Events arriving later than this overlap need an operator-controlled backfill: pause Wazuh scheduling, wait for running jobs to stop, back up state, set this integration's `events_synced_until` to an earlier timezone-aware timestamp through Django management tooling, then resume scheduling. Existing event identities prevent duplicates. Backfill is limited by the vendor index retention period; it cannot recover alerts already deleted upstream.

Monitor the checkpoint and `last_error` displayed in Integrations. Alert when the checkpoint is more than ten minutes behind or health becomes `DEGRADED`. Each task has a 220-second page budget, a 270-second soft limit and 300-second hard limit; its shared lease expires after 360 seconds. A run processes at most 1,000 pages and preserves its last completed window on budget exhaustion. Benchmark representative alert volumes before changing limits. A single five-minute window larger than that budget requires partitioned ingestion or more dedicated capacity; the application reports degraded health instead of silently discarding the excess.

Other bounds: at most 10,000 agents per sync (larger groups are rejected rather than silently truncated) and 100 package entries per endpoint inventory fetch. No automated VM provisioning, full agent lifecycle UI, active-response execution or complete FIM/SCA drill-down is supplied.

Source: https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html and https://github.com/wazuh/wazuh-docker/tree/v4.14.8 . Vendor components retain their licenses and system requirements.

Indexer pagination follows https://docs.opensearch.org/latest/api-reference/search-apis/scroll/ . Pagination, retry, checkpoint and isolation tests use controlled provider fixtures. A live Wazuh acceptance run is still required with your deployed version, TLS certificates, RBAC and index permissions, including permission to use and clear scroll contexts.
