import secrets
import time
import pyotp
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.sessions.models import Session
from django.http import HttpResponseForbidden
from django.shortcuts import redirect, get_object_or_404
from apps.dashboard.presentation import render
from django.utils import timezone
from django.views.decorators.http import require_POST
from .models import User, DeviceSession, LoginRecord, APIToken
from .security import consume_mfa, enable_mfa, throttle, log_login, register_session
from apps.core.crypto import encrypt, decrypt
from apps.core.audit import record
from apps.core.models import OrganizationMembership


def login_view(request):
    if request.method == "POST":
        email = request.POST.get("email", "").strip().lower()
        if not throttle("login:" + request.META.get("REMOTE_ADDR", "") + ":" + email) or not throttle(
            "ip:" + request.META.get("REMOTE_ADDR", ""), 30
        ):
            return render(
                request,
                "registration/login.html",
                {"error": "Too many attempts. Try again in 15 minutes."},
                status=429,
            )
        user = authenticate(request, email=email, password=request.POST.get("password", ""))
        if user:
            logout(request)
            if user.mfa_enabled:
                request.session.cycle_key()
                request.session["pending_user"] = str(user.pk)
                request.session["pending_until"] = time.time() + 300
                return redirect("mfa_verify")
            login(request, user)
            register_session(request)
            log_login(request, user, email, True)
            return redirect("mfa_setup")
        log_login(request, None, email, False)
        return render(
            request,
            "registration/login.html",
            {"error": "The email or password was not accepted."},
            status=400,
        )
    return render(request, "registration/login.html")


def mfa_verify(request):
    user = request.user if request.user.is_authenticated else None
    if not user:
        if request.session.get("pending_until", 0) < time.time():
            return redirect("login")
        user = User.objects.filter(pk=request.session.get("pending_user"), is_active=True).first()
    if not user:
        return redirect("login")
    error = ""
    if request.method == "POST":
        if throttle("mfa:" + str(user.pk)) and consume_mfa(user, request.POST.get("code", "")):
            login(request, user)
            request.session["mfa_verified"] = True
            request.session.pop("pending_user", None)
            request.session.pop("pending_until", None)
            register_session(request)
            log_login(request, user, user.email, True)
            for member in user.memberships.filter(active=True):
                record(member.organization, user, "auth.login", request=request)
            return redirect("overview")
        log_login(request, user, user.email, False)
        error = "Invalid or already used code, or attempt limit reached."
    return render(request, "registration/mfa.html", {"error": error, "mode": "verify"})


@login_required
def mfa_setup(request):
    if request.user.mfa_enabled:
        return redirect("overview" if request.session.get("mfa_verified") else "mfa_verify")
    if "pending_totp" not in request.session:
        request.session["pending_totp"] = encrypt({"secret": pyotp.random_base32()})
    secret = decrypt(request.session["pending_totp"])["secret"]
    error = ""
    if request.method == "POST":
        try:
            if not throttle("enroll:" + str(request.user.pk)):
                raise ValueError("Try again in 15 minutes.")
            codes = enable_mfa(request.user, secret, request.POST.get("code", ""))
            request.session.pop("pending_totp", None)
            request.session["mfa_verified"] = True
            if request.organization:
                record(request.organization, request.user, "auth.mfa_enabled", request=request)
            return render(request, "registration/recovery.html", {"codes": codes})
        except ValueError as exc:
            error = str(exc)
    return render(
        request,
        "registration/mfa.html",
        {
            "mode": "setup",
            "secret": secret,
            "error": error,
            "uri": pyotp.TOTP(secret).provisioning_uri(request.user.email, issuer_name="DPO Shield"),
        },
    )


@require_POST
@login_required
def logout_view(request):
    if request.organization:
        record(request.organization, request.user, "auth.logout", request=request)
    logout(request)
    return redirect("login")


@login_required
def sessions(request):
    if not request.session.get("mfa_verified"):
        return redirect("mfa_verify")
    if request.method == "POST":
        token_id = request.POST.get("token_id")
        if token_id:
            token = get_object_or_404(APIToken, pk=token_id, user=request.user)
            token.revoked_at = timezone.now()
            token.save(update_fields=["revoked_at"])
        else:
            device = get_object_or_404(DeviceSession, pk=request.POST.get("device"), user=request.user)
            Session.objects.filter(session_key=device.session_key).delete()
            device.revoked_at = timezone.now()
            device.save(update_fields=["revoked_at"])
        if request.organization:
            record(request.organization, request.user, "auth.session_revoked", request=request)
        messages.success(request, "Session revoked.")
        return redirect("sessions")
    return render(
        request,
        "registration/sessions.html",
        {
            "devices": DeviceSession.objects.filter(user=request.user).order_by("-created_at"),
            "logins": LoginRecord.objects.filter(user=request.user).order_by("-created_at")[:30],
            "tokens": APIToken.objects.filter(user=request.user, revoked_at__isnull=True),
        },
    )


@login_required
@require_POST
def switch_org(request):
    member = get_object_or_404(
        OrganizationMembership,
        user=request.user,
        organization_id=request.POST.get("organization"),
        active=True,
    )
    request.session["organization_id"] = str(member.organization_id)
    return redirect("overview")


@login_required
@require_POST
def rotate_recovery(request):
    if not throttle("recovery:" + str(request.user.pk)) or not consume_mfa(
        request.user, request.POST.get("code", "")
    ):
        return HttpResponseForbidden("A fresh MFA code is required.")
    from django.contrib.auth.hashers import make_password

    codes = [secrets.token_hex(6) for _ in range(8)]
    request.user.recovery_hashes = [make_password(c) for c in codes]
    request.user.save(update_fields=["recovery_hashes"])
    if request.organization:
        record(request.organization, request.user, "auth.recovery_rotated", request=request)
    return render(request, "registration/recovery.html", {"codes": codes})
