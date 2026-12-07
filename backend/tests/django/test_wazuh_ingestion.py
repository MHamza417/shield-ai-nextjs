"""Wazuh pagination, outage recovery, tenant isolation and bounded ingestion."""

from datetime import timedelta
from unittest.mock import Mock, patch

import pytest
from django.core.cache import cache
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from apps.core import models as m
from apps.core.services import integrations
from apps.core.tasks import sync_endpoint_integration
from integrations.base import ConnectorError
from integrations.wazuh import WazuhConnector


def event(number, *, index="wazuh-alerts-4.x-test", agent="001", timestamp=None):
    return {
        "_id": str(number),
        "_index": index,
        "_source": {
            "agent": {"id": agent},
            "timestamp": (timestamp or timezone.now()).isoformat(),
            "rule": {"id": "1001", "level": 12, "description": "Fixture alert"},
        },
    }


@pytest.fixture
def integration(estate):
    item = m.Integration.objects.create(
        organization=estate["org"],
        kind="WAZUH",
        name="Fixture Wazuh",
        endpoint="https://wazuh.example:55000",
        enabled=True,
        approved=True,
        events_synced_until=timezone.now() - timedelta(minutes=3),
    )
    m.Endpoint.objects.create(
        organization=estate["org"],
        integration=item,
        remote_id="001",
        name="Owned endpoint",
        asset=estate["asset"],
    )
    return item


def test_connector_scopes_snapshot_and_uses_latest_cursor():
    connector = WazuhConnector({"endpoint": "https://wazuh.example", "group": "tenant-a"}, {})
    transport = Mock()
    transport.request.side_effect = [
        {"_scroll_id": "first", "hits": {"hits": [event(1)]}},
        {"_scroll_id": "second", "hits": {"hits": []}},
        {"succeeded": True},
    ]
    since, until = "2026-10-24T00:00:00+00:00", "2026-10-24T00:05:00+00:00"
    with (
        patch.object(connector, "indexer_client", return_value=transport),
        patch.object(connector, "sync_assets", return_value=[{"id": "001"}]) as assets,
    ):
        first = connector.fetch_events(since, until)
        second = connector.fetch_events(since, until, first["scroll_id"])
        connector.clear_events(second["scroll_id"])
    query = transport.request.call_args_list[0].kwargs["data"]
    assert query["query"]["bool"]["filter"] == [
        {"terms": {"agent.id": ["001"]}},
        {"range": {"timestamp": {"gte": since, "lt": until}}},
    ]
    assert query["size"] == 500 and query["sort"] == ["_doc"]
    assert transport.request.call_args_list[1].kwargs["data"]["scroll_id"] == "first"
    assert transport.request.call_args_list[2].args == ("DELETE", "_search/scroll")
    assert transport.request.call_args_list[2].kwargs["data"] == {"scroll_id": ["second"]}
    assets.assert_called_once()


@pytest.mark.parametrize("failure", [{"timed_out": True}, {"_shards": {"failed": 1}}])
def test_partial_indexer_results_are_rejected_and_scroll_cleared(failure):
    connector = WazuhConnector({}, {})
    transport = Mock()
    transport.request.return_value = {"_scroll_id": "cursor", "hits": {"hits": [event(1)]}, **failure}
    with (
        patch.object(connector, "indexer_client", return_value=transport),
        patch.object(connector, "clear_events") as clear,
    ):
        with pytest.raises(ConnectorError, match="incomplete"):
            connector.fetch_events("unused", scroll_id="cursor")
        clear.assert_called_once_with("cursor")


@pytest.mark.parametrize(
    "response",
    [
        {"hits": {}},
        {"hits": {"hits": [event(1)]}},
        {"_scroll_id": "cursor", "hits": {"hits": [event(1)] * 501}},
    ],
)
def test_invalid_pages_cannot_be_reported_as_complete(response):
    connector = WazuhConnector({}, {})
    transport = Mock()
    transport.request.return_value = response
    with patch.object(connector, "indexer_client", return_value=transport):
        with pytest.raises(ConnectorError):
            connector.fetch_events("unused", scroll_id="cursor")


def test_agent_limit_fails_instead_of_silently_truncating():
    connector = WazuhConnector({"group": "tenant-a"}, {})
    transport = Mock()
    transport.request.return_value = {
        "data": {
            "affected_items": [{"id": str(i)} for i in range(500)],
            "total_affected_items": 10001,
        }
    }
    with patch.object(connector, "client", return_value=transport):
        with pytest.raises(ConnectorError, match="10,000"):
            connector.sync_assets()
    assert transport.request.call_count == 20


@pytest.mark.django_db
def test_batched_import_is_scoped_idempotent_and_distinguishes_daily_indices(integration):
    rows = [event(i) for i in range(500)]
    rows += [event(1), event(1, index="wazuh-alerts-4.x-next-day"), event(600, agent="foreign")]
    with CaptureQueriesContext(connection) as queries:
        assert integrations.import_wazuh_events(integration, rows) == 501
    assert len(queries) < 20  # No query per endpoint/event; bounded bulk inserts.
    assert integrations.import_wazuh_events(integration, rows) == 0
    assert m.SecurityEventReference.objects.count() == 501
    assert set(m.SecurityEventReference.objects.values_list("organization_id", flat=True)) == {
        integration.organization_id,
    }


@pytest.mark.django_db
def test_legacy_event_identity_does_not_duplicate_on_upgrade(integration):
    m.SecurityEventReference.objects.create(
        organization=integration.organization,
        source="WAZUH",
        source_event_id="1",
        timestamp=timezone.now(),
        category="security",
        severity="HIGH",
        title="Existing",
        raw_reference="wazuh-alerts-4.x-test/1",
    )
    assert integrations.import_wazuh_events(integration, [event(1)]) == 0
    assert integrations.import_wazuh_events(integration, [event(1, index="another-index")]) == 1


def paged_provider(rows, *, fail=False):
    def request(item, operation, **kwargs):
        if operation == "clear_events":
            return {"cleared": True}
        if kwargs["scroll_id"] is None:
            return {"items": rows[:500], "scroll_id": "page-one"}
        if kwargs["scroll_id"] == "page-one":
            if fail:
                raise ConnectorError("Fixture provider outage")
            return {"items": rows[500:], "scroll_id": "page-two"}
        return {"items": [], "scroll_id": "page-three"}

    return request


@pytest.mark.django_db
def test_more_than_500_events_are_imported_before_checkpoint_advances(integration):
    before = integration.events_synced_until
    with patch.object(
        integrations, "engine_request", side_effect=paged_provider([event(i) for i in range(501)])
    ) as rpc:
        assert integrations.sync_wazuh_events(integration) == 501
    integration.refresh_from_db()
    assert integration.events_synced_until > before
    assert m.SecurityEventReference.objects.count() == 501
    assert rpc.call_args.kwargs == {"scroll_id": "page-three"}


@pytest.mark.django_db
def test_failed_page_replays_window_without_duplicates(integration):
    before = integration.events_synced_until
    rows = [event(i) for i in range(501)]
    with patch.object(integrations, "engine_request", side_effect=paged_provider(rows, fail=True)):
        with pytest.raises(ConnectorError):
            integrations.sync_wazuh_events(integration)
    integration.refresh_from_db()
    assert integration.events_synced_until == before
    assert m.SecurityEventReference.objects.count() == 500
    with patch.object(integrations, "engine_request", side_effect=paged_provider(rows)):
        assert integrations.sync_wazuh_events(integration) == 1
    assert m.SecurityEventReference.objects.count() == 501
    integration.refresh_from_db()
    assert integration.events_synced_until > before


@pytest.mark.django_db
def test_completed_backlog_windows_survive_failure_in_later_window(integration):
    before = timezone.now() - timedelta(hours=1)
    integration.events_synced_until = before
    integration.save(update_fields=["events_synced_until"])
    with patch.object(
        integrations,
        "engine_request",
        side_effect=[
            {"items": [], "scroll_id": None},
            ConnectorError("Fixture outage"),
        ],
    ):
        with pytest.raises(ConnectorError):
            integrations.sync_wazuh_events(integration)
    integration.refresh_from_db()
    assert integration.events_synced_until == before + timedelta(minutes=5)


@pytest.mark.django_db
def test_overlapping_worker_does_not_start_second_import(integration):
    cache.add("wazuh-sync:" + str(integration.pk), "other-worker", timeout=360)
    with patch.object(integrations, "sync_wazuh") as sync:
        sync_endpoint_integration(str(integration.pk))
        sync.assert_not_called()
    assert cache.get("wazuh-sync:" + str(integration.pk)) == "other-worker"


@pytest.mark.django_db
def test_first_failure_persists_horizon_and_reports_degraded(integration):
    integration.events_synced_until = None
    integration.save(update_fields=["events_synced_until"])
    with patch.object(integrations, "sync_wazuh", side_effect=ConnectorError("Fixture outage")):
        sync_endpoint_integration(str(integration.pk))
    integration.refresh_from_db()
    assert integration.events_synced_until is not None
    assert integration.health == "DEGRADED"
    assert "checkpoint retained" in integration.last_error
    assert cache.get("wazuh-sync:" + str(integration.pk)) is None


@pytest.mark.django_db
def test_revoked_approval_does_not_advance_checkpoint(integration):
    before = integration.events_synced_until

    def revoke(item, operation, **kwargs):
        m.Integration.objects.filter(pk=integration.pk).update(approved=False)
        return {"items": [], "scroll_id": None}

    with patch.object(integrations, "engine_request", side_effect=revoke):
        with pytest.raises(ConnectorError, match="approval"):
            integrations.sync_wazuh_events(integration)
    integration.refresh_from_db()
    assert integration.events_synced_until == before


@pytest.mark.django_db
def test_ui_queues_wazuh_work_and_rejects_unapproved_integrations(authed, integration):
    with patch("apps.core.tasks.sync_endpoint_integration.delay") as queue:
        response = authed.post(
            f"/integrations/{integration.pk}/action/", {"action": "sync"}, HTTP_X_SHIELD_UI="1"
        )
        assert response.status_code == 200
        assert response.json()["redirect"] == "/integrations/"
        queue.assert_called_once_with(str(integration.pk))
        queue.reset_mock()
        integration.approved = False
        integration.save(update_fields=["approved"])
        response = authed.post(
            f"/integrations/{integration.pk}/action/", {"action": "sync"}, HTTP_X_SHIELD_UI="1"
        )
        assert response.status_code == 400
        assert "approval" in response.json()["error"]
        queue.assert_not_called()
