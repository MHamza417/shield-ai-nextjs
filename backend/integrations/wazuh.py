import base64
import logging
from datetime import datetime, timezone
from urllib.parse import quote
from .base import BaseSecurityConnector, ServiceHTTP, ConnectorError

logger = logging.getLogger("shield.integrations")


class WazuhConnector(BaseSecurityConnector):
    capabilities = frozenset({"health", "assets", "events", "inventory"})

    def client(self):
        credentials = base64.b64encode(
            (self.secrets.get("username", "") + ":" + self.secrets.get("password", "")).encode()
        ).decode()
        client = ServiceHTTP(
            self.config["endpoint"],
            {"Authorization": "Basic " + credentials},
            ca_file=self.config.get("ca_file"),
            allowed_origins=self.allowed_origins,
        )
        token = (
            client.request("POST", "security/user/authenticate", params={"raw": "true"}, raw=True)
            .decode()
            .strip()
            .strip('"')
        )
        if not token or len(token) > 8192:
            raise ConnectorError("Invalid authentication response.")
        client.headers = {"Authorization": "Bearer " + token}
        return client

    def health_check(self):
        self.client().request("GET", "")
        return {"status": "CONNECTED", "message": "Authenticated Wazuh API connection."}

    def sync_assets(self):
        group = self.config.get("group", "")
        if not group:
            raise ConnectorError("A tenant-specific Wazuh group must be approved.")
        client = self.client()
        items = []
        offset = 0
        while offset < 10000:
            data = client.request(
                "GET", "groups/" + quote(group, safe="") + "/agents", params={"limit": 500, "offset": offset}
            )["data"]
            batch = data.get("affected_items")
            total = data.get("total_affected_items")
            if not isinstance(batch, list) or not isinstance(total, int) or data.get("failed_items"):
                raise ConnectorError("Wazuh returned an incomplete agent inventory.")
            items.extend(batch)
            if len(items) >= total:
                break
            if not batch:
                raise ConnectorError("Wazuh agent inventory ended before the reported total.")
            offset += 500
        else:
            raise ConnectorError("Wazuh group exceeds the supported 10,000-agent inventory limit.")
        return items

    def inventory(self, agent_id):
        allowed = {str(x["id"]) for x in self.sync_assets()}
        if str(agent_id) not in allowed:
            raise ConnectorError("Agent is outside approved organization group.")
        client = self.client()
        aid = quote(str(agent_id), safe="")
        return {
            "os": client.request("GET", f"syscollector/{aid}/os"),
            "hardware": client.request("GET", f"syscollector/{aid}/hardware"),
            "packages": client.request("GET", f"syscollector/{aid}/packages", params={"limit": 100}),
            "sca": client.request("GET", f"sca/{aid}"),
        }

    def indexer_client(self):
        indexer = self.config.get("indexer_endpoint")
        if not indexer:
            raise ConnectorError("Wazuh indexer endpoint is not configured.")
        auth = base64.b64encode(
            (
                self.secrets.get("indexer_username", "") + ":" + self.secrets.get("indexer_password", "")
            ).encode()
        ).decode()
        return ServiceHTTP(
            indexer,
            {"Authorization": "Basic " + auth},
            ca_file=self.config.get("ca_file"),
            allowed_origins=self.allowed_origins,
        )

    def fetch_events(self, since, until=None, scroll_id=None):
        """Return one bounded page; the worker imports it before requesting another."""
        client = self.indexer_client()
        if scroll_id:
            self.validate_scroll_id(scroll_id)
            response = client.request("POST", "_search/scroll", data={"scroll": "2m", "scroll_id": scroll_id})
        else:
            until = until or datetime.now(timezone.utc).isoformat()
            try:
                start, end = datetime.fromisoformat(since), datetime.fromisoformat(until)
                if start.tzinfo is None or end.tzinfo is None or start >= end:
                    raise ValueError
            except (TypeError, ValueError):
                raise ConnectorError("A valid timezone-aware event window is required.") from None
            agents = [str(x["id"]) for x in self.sync_assets()]
            if not agents:
                return {"items": [], "scroll_id": None}
            response = client.request(
                "POST",
                "wazuh-alerts-*/_search",
                params={"scroll": "2m"},
                data=self.event_query(agents, since, until),
            )
        cursor = response.get("_scroll_id")
        if cursor:
            self.validate_scroll_id(cursor)
        if response.get("timed_out") or response.get("_shards", {}).get("failed", 0):
            if cursor:
                try:
                    self.clear_events(cursor)
                except ConnectorError:
                    logger.warning("Wazuh scroll cleanup failed; context will expire.")
            raise ConnectorError("Wazuh indexer returned an incomplete event page.")
        items = response.get("hits", {}).get("hits")
        if not isinstance(items, list) or len(items) > 500 or (items and not cursor):
            raise ConnectorError("Invalid Wazuh event page or missing scroll cursor.")
        return {"items": items, "scroll_id": cursor}

    @staticmethod
    def validate_scroll_id(scroll_id):
        if not isinstance(scroll_id, str) or not 1 <= len(scroll_id) <= 65536:
            raise ConnectorError("Invalid Wazuh scroll cursor.")

    def clear_events(self, scroll_id):
        self.validate_scroll_id(scroll_id)
        self.indexer_client().request("DELETE", "_search/scroll", data={"scroll_id": [scroll_id]})
        return {"cleared": True}

    @staticmethod
    def event_query(agents, since, until):
        return {
            "size": 500,
            "query": {
                "bool": {
                    "filter": [
                        {"terms": {"agent.id": agents}},
                        {"range": {"timestamp": {"gte": since, "lt": until}}},
                    ]
                }
            },
            "sort": ["_doc"],
            "track_total_hits": False,
            "_source": [
                "timestamp",
                "agent",
                "rule",
                "data.srcip",
                "data.dstip",
                "data.srcuser",
                "decoder",
                "location",
            ],
        }
