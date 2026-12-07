import hashlib
import secrets
import time
import pyotp
from django.contrib.auth.hashers import check_password, make_password
from django.core.cache import cache
from django.db import transaction
from .models import User, LoginRecord, DeviceSession
from apps.core.crypto import encrypt, decrypt


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def throttle(key, limit=5, seconds=900):
    key = "auth:" + digest(key)
    if cache.add(key, 1, timeout=seconds):
        return True
    try:
        value = cache.incr(key)
    except ValueError:
        cache.set(key, 1, timeout=seconds)
        value = 1
    return value <= limit


@transaction.atomic
def consume_mfa(user, code):
    user = User.objects.select_for_update().get(pk=user.pk)
    if not user.mfa_enabled or not user.totp_ciphertext:
        return False
    code = str(code).strip()
    totp = pyotp.TOTP(decrypt(user.totp_ciphertext)["secret"])
    step = int(time.time()) // 30
    for candidate in (step - 1, step, step + 1):
        if candidate > user.last_totp_step and secrets.compare_digest(totp.at(candidate * 30), code):
            user.last_totp_step = candidate
            user.save(update_fields=["last_totp_step"])
            return True
    for i, hashed in enumerate(user.recovery_hashes):
        if check_password(code, hashed):
            values = list(user.recovery_hashes)
            values.pop(i)
            user.recovery_hashes = values
            user.save(update_fields=["recovery_hashes"])
            return True
    return False


@transaction.atomic
def enable_mfa(user, secret, code):
    locked = User.objects.select_for_update().get(pk=user.pk)
    if locked.mfa_enabled:
        raise ValueError("MFA is already enabled.")
    totp = pyotp.TOTP(secret)
    if not totp.verify(str(code), valid_window=1):
        raise ValueError("The authenticator code was not accepted.")
    codes = [secrets.token_hex(6) for _ in range(8)]
    locked.totp_ciphertext = encrypt({"secret": secret})
    locked.recovery_hashes = [make_password(x) for x in codes]
    locked.mfa_enabled = True
    locked.last_totp_step = int(time.time()) // 30
    locked.save(update_fields=["totp_ciphertext", "recovery_hashes", "mfa_enabled", "last_totp_step"])
    return codes


def log_login(request, user, email, success):
    LoginRecord.objects.create(
        user=user,
        email_hash=digest(email.lower()),
        success=success,
        ip=request.META.get("REMOTE_ADDR"),
        user_agent=request.META.get("HTTP_USER_AGENT", "")[:300],
    )


def register_session(request):
    request.session.save()
    DeviceSession.objects.get_or_create(
        session_key=request.session.session_key,
        defaults={
            "user": request.user,
            "ip": request.META.get("REMOTE_ADDR"),
            "user_agent": request.META.get("HTTP_USER_AGENT", "")[:300],
        },
    )
