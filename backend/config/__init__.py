import os

if os.getenv("MYSQL_DRIVER", "pymysql") == "pymysql":
    import pymysql

    pymysql.install_as_MySQLdb()
from .celery import app as celery_app

__all__ = ("celery_app",)
