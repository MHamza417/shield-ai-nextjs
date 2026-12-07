import json
from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured


def cipher():
    if not settings.INTEGRATION_ENCRYPTION_KEY:
        raise ImproperlyConfigured("INTEGRATION_ENCRYPTION_KEY is required.")
    return Fernet(settings.INTEGRATION_ENCRYPTION_KEY.encode())


def encrypt(value):
    return cipher().encrypt(json.dumps(value, separators=(",", ":")).encode()).decode()


def decrypt(value):
    if not value:
        return {}
    try:
        return json.loads(cipher().decrypt(value.encode()))
    except (InvalidToken, ValueError):
        raise ImproperlyConfigured(
            "Encrypted configuration cannot be opened with the configured master key."
        ) from None
