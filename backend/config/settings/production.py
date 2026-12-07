from .base import *  # noqa: F403

DEBUG = False
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
# Production network permits connections to Gunicorn only from the TLS proxy.
if len(SECRET_KEY) < 50 or not INTEGRATION_ENCRYPTION_KEY or len(GATEWAY_SIGNING_KEY) < 40:  # noqa: F405
    raise ImproperlyConfigured("Production requires independent strong signing/encryption keys.")  # noqa: F405
if not APP_BASE_URL.startswith("https://") or "*" in ALLOWED_HOSTS:  # noqa: F405
    raise ImproperlyConfigured("Production requires HTTPS and explicit allowed hosts.")  # noqa: F405
if not GATEWAY_URL.startswith("https://"):  # noqa: F405
    raise ImproperlyConfigured("Production scanner gateway requires authenticated HTTPS.")  # noqa: F405

if not os.getenv("DB_PASSWORD") or os.getenv("DB_ENGINE") == "sqlite":
    raise ImproperlyConfigured("Production requires MySQL credentials, never SQLite.")
if env_bool("ALLOW_DEMO_SEED") or env_bool("LOCAL_EAGER"):
    raise ImproperlyConfigured("Production forbids demo seeding and eager task execution.")
if not CSRF_TRUSTED_ORIGINS or any(not origin.startswith("https://") for origin in CSRF_TRUSTED_ORIGINS):
    raise ImproperlyConfigured("Production CSRF origins must use HTTPS.")
from cryptography.fernet import Fernet
try:
    Fernet(INTEGRATION_ENCRYPTION_KEY.encode())
except (ValueError, TypeError) as exc:
    raise ImproperlyConfigured("Invalid integration encryption key.") from exc
