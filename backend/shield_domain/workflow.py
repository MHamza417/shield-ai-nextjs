from datetime import datetime, timezone


class PolicyError(ValueError):
    pass


TRANSITIONS = {
    "NEW": {"TRIAGED", "CONFIRMED", "FALSE_POSITIVE"},
    "TRIAGED": {"CONFIRMED", "IN_PROGRESS", "FALSE_POSITIVE", "RISK_ACCEPTED"},
    "CONFIRMED": {"IN_PROGRESS", "RISK_ACCEPTED", "FALSE_POSITIVE"},
    "IN_PROGRESS": {"REMEDIATED", "RISK_ACCEPTED"},
    "REMEDIATED": {"VERIFICATION_PENDING", "REOPENED"},
    "VERIFICATION_PENDING": {"VERIFIED_FIXED", "REOPENED"},
    "VERIFIED_FIXED": {"REOPENED"},
    "RISK_ACCEPTED": {"TRIAGED", "REOPENED"},
    "FALSE_POSITIVE": {"REOPENED"},
    "REOPENED": {"TRIAGED", "CONFIRMED", "IN_PROGRESS"},
}


def transition(old, new, *, evidence="", verified_scan=False, approval=False):
    if new not in TRANSITIONS.get(old, set()):
        raise PolicyError(f"Transition {old} → {new} is not permitted.")
    if new in {"FALSE_POSITIVE", "REMEDIATED", "VERIFIED_FIXED", "RISK_ACCEPTED"} and not evidence.strip():
        raise PolicyError("Evidence or a reason is required.")
    if new == "VERIFIED_FIXED" and not verified_scan:
        raise PolicyError("A completed scoped verification assessment and reviewer evidence are required.")
    if new in {"RISK_ACCEPTED", "FALSE_POSITIVE"} and not approval:
        raise PolicyError("Security administrator approval is required.")
    return new


def check_authorization(
    asset, authorization, profile, *, global_paused=False, org_paused=False, now=None, confirmed=False
):
    now = now or datetime.now(timezone.utc)
    if global_paused or org_paused:
        raise PolicyError("Scanning is paused by a kill switch.")
    if asset["state"] != "SCAN_AUTHORIZED" or not authorization:
        raise PolicyError("Target is not authorized for scanning.")
    if authorization.get("revoked"):
        raise PolicyError("Target authorization has been revoked.")
    expiry = authorization.get("expires_at")
    if not expiry or expiry <= now:
        raise PolicyError("Target authorization expired.")
    if profile["slug"] not in authorization.get("approved_profiles", []):
        raise PolicyError("The selected scan class is outside authorized scope.")
    if asset.get("environment") == "PRODUCTION" and not profile.get("production_allowed", False):
        raise PolicyError("This scan profile cannot run against production.")
    if profile.get("intrusiveness") == "ACTIVE" and not confirmed:
        raise PolicyError("Active assessment needs explicit confirmation.")
    if asset.get("asset_type") == "NETWORK_RANGE" and not authorization.get("enhanced"):
        raise PolicyError("Network ranges need platform-approved enhanced authorization.")
    return True
