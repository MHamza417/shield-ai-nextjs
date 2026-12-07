from .wazuh import WazuhConnector
from .greenbone import GreenboneConnector
from .zap import ZapConnector
from .tenable import TenableConnector
from .burp import BurpDastConnector
from .base import NotConfigured

REGISTRY = {
    "WAZUH": WazuhConnector,
    "GREENBONE": GreenboneConnector,
    "ZAP": ZapConnector,
    "TENABLE": TenableConnector,
    "BURP": BurpDastConnector,
}


def connector(kind, config, secrets, allowed_origins):
    cls = REGISTRY.get(kind)
    if not cls:
        raise NotConfigured("The requested engine is not configured for this operation.")
    return cls(config, secrets, allowed_origins=allowed_origins)
