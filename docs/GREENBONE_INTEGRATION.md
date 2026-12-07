# Greenbone Community / GMP integration

Implemented: GMP health, approved target creation, task creation/start/status/stop, bounded XML parsing and finding normalization. Greenbone is a full separate engine with its own database and feed components. **No live GMP scan or Docker run was possible in this environment.**

```sh
python scripts/prepare_security.py greenbone
docker compose -f .vendor/greenbone/compose.yaml pull
```

The script downloads the official Community container manifest, validates expected service names, records the source SHA-256 and restricts the example scanner networks to the local lab. Inspect and pin resolved image digests before starting with `up -d`; vendor manifest tags are mutable. Feed loading can take substantial time. This is a configuration scaffold, not a claim that feed initialization completed.

Immediately rotate the engine's admin password using the vendor's documented `gvmd --user=admin --new-password=...` procedure inside the gvmd service. The generated `GREENBONE_PASSWORD` in `.env` is a candidate credential; **the preparation script does not apply it inside an unstarted engine**. Avoid exposing it in shared shell histories/process listings. Confirm successful rotation and create a restricted API identity before connecting Shield.

`infrastructure/gateway-vendor.example.yml` mounts `shield-greenbone_gvmd_socket_vol` at `/run/gvmd`. Confirm the volume name and actual socket group before setting `GMP_SOCKET_GID`. Do not chmod the socket world-writable. The only accepted local GMP socket is `/run/gvmd/gvmd.sock`. Alternatively configure verified GMP TLS with an explicit CA and approved service origin.

Integration endpoint: operator-approved logical origin such as `https://greenbone:9390`. Credentials JSON: `username`, `password`, optionally `ssh_credential_id` referring to an engine-stored authorized SSH credential. Configuration fields: `socket_path`, `approved_targets` (exact IP/CIDR strings), `safe_config_id`, `scanner_id`, `port_list_id`, and `egress_enforced:true` only after network review. Retrieve real IDs from your engine; no IDs or credentials are invented.

Authorize an explicit lab IP scope with enhanced approval for ranges. Start the safe-infrastructure profile, verify its engine task exists, poll to completion, inspect imported findings and test cancellation/revocation. Authenticated scans require a reviewed maintenance window and credential reference. Vendor rate/host/port policies must match the application profile; flags alone do not enforce them.

Source: https://greenbone.github.io/docs/latest/22.4/container/index.html . Feed licensing, scanner capabilities and distribution obligations must be reviewed separately. Full feed/container acceptance remains a release gate.
