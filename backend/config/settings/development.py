from .base import *  # noqa: F403

# Debug never defaults on, even for local use; branded failures hide tracebacks.
DEBUG = env_bool("DEBUG", False)  # noqa: F405
if os.getenv("DB_ENGINE") == "sqlite":  # noqa: F405
    DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": os.getenv("SQLITE_PATH", str(PROJECT_DIR / "database" / "dev.sqlite3"))}}  # noqa: F405
if os.getenv("LOCAL_EAGER") == "1":  # noqa: F405
    CELERY_TASK_ALWAYS_EAGER = True
    CELERY_TASK_EAGER_PROPAGATES = True
    CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend"
