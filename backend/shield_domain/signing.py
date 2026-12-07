import hashlib
import hmac
import secrets
import time


def signature(key, timestamp, nonce, body):
    message = str(timestamp).encode() + b"." + nonce.encode() + b"." + body
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


def signed_headers(key, body):
    if len(key) < 40:
        raise ValueError("Signing key is missing or too short.")
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    return {
        "X-Shield-Timestamp": timestamp,
        "X-Shield-Nonce": nonce,
        "X-Shield-Signature": signature(key, timestamp, nonce, body),
    }


def verify_signature(key, headers, body, *, now=None):
    if len(key) < 40:
        return False
    try:
        timestamp = headers.get("X-Shield-Timestamp", "")
        nonce = headers.get("X-Shield-Nonce", "")
        if (
            abs((now or time.time()) - int(timestamp)) > 60
            or len(nonce) != 32
            or not all(c in "0123456789abcdef" for c in nonce)
        ):
            return False
        return hmac.compare_digest(
            signature(key, timestamp, nonce, body), headers.get("X-Shield-Signature", "")
        )
    except (TypeError, ValueError):
        return False
