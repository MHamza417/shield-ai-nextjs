import json
import logging
from shield_domain.redaction import redact


class SafeJSONFormatter(logging.Formatter):
    def format(self, record):
        # Exception messages can contain credentials, URLs, or hostile body text.
        # Log the type and correlation ID, not exception arguments or raw request data.
        result = {
            "level": record.levelname,
            "logger": record.name,
            "message": redact(record.getMessage()),
            "request_id": getattr(record, "request_id", None),
        }
        if record.exc_info:
            result["exception_type"] = record.exc_info[0].__name__
        return json.dumps(result, default=str)
