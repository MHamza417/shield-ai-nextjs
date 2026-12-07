"""Versioned, deterministic risk and coverage-aware posture scoring."""

from decimal import Decimal, ROUND_HALF_UP
from hashlib import sha256
import json

D = Decimal
SEVERITY_BASE = {"CRITICAL": "9.5", "HIGH": "8", "MEDIUM": "5", "LOW": "2", "INFORMATIONAL": "0"}
TERMINAL = {"VERIFIED_FIXED", "FALSE_POSITIVE"}


def dec(value, low="0", high="100"):
    result = D(str(value or 0))
    if not result.is_finite():
        raise ValueError("Risk inputs must be finite.")
    return max(D(low), min(D(high), result))


def score_finding(
    *,
    cvss=0,
    epss=0,
    kev=False,
    criticality="MEDIUM",
    internet_facing=False,
    production=False,
    age_days=0,
    detections=1,
    verified_controls=0,
    authentication_required=False,
):
    parts = {
        "technical": dec(cvss, high="10") * 6,
        "known_exploited": D(18 if kev else 0),
        "epss": dec(epss, high="1") * 10,
        "asset_criticality": D({"LOW": 0, "MEDIUM": 3, "HIGH": 6, "MISSION_CRITICAL": 9}.get(criticality, 3)),
        "internet_exposure": D(7 if internet_facing else 0),
        "production": D(3 if production else 0),
        "age": min(dec(age_days) / 30, D(3)),
        "repeat_detection": min(max(dec(detections) - 1, D(0)), D(3)),
        "verified_controls": -min(dec(verified_controls), D(10)),
        "authentication_required": D(-2 if authentication_required else 0),
    }
    score = max(D(0), min(D(100), sum(parts.values()))).quantize(D("0.01"), rounding=ROUND_HALF_UP)
    severity = (
        "CRITICAL"
        if score >= 85
        else "HIGH"
        if score >= 65
        else "MEDIUM"
        if score >= 35
        else "LOW"
        if score > 0
        else "INFORMATIONAL"
    )
    return {
        "score": str(score),
        "severity": severity,
        "version": "shield-risk-1",
        "factors": {k: str(v) for k, v in parts.items()},
    }


def fingerprint(organization, asset, *, cve="", issue_key="", component="", location=""):
    # Do not collapse all findings sharing a broad CWE into a single vulnerability.
    identity = (cve or issue_key).strip().lower()
    if not identity:
        raise ValueError("A stable CVE or issue key is required.")
    payload = [str(organization), str(asset), identity, component.strip().lower(), location.strip()]
    return sha256(json.dumps(payload, separators=(",", ":")).encode()).hexdigest()


def security_score(findings, *, asset_count, assessed_assets):
    """Risk score is not a guarantee. Empty/unmeasured estates have no score."""
    if not asset_count or not assessed_assets:
        return {
            "score": None,
            "coverage": "0.00",
            "reason": "No completed assessment evidence",
            "version": "shield-posture-1",
        }
    active = [dec(x["risk_score"]) for x in findings if x["status"] not in TERMINAL]
    # Worst risk dominates; long tails add a bounded penalty.
    worst = max(active, default=D(0))
    tail = min(sum(active, D(0)) / D(max(asset_count, 1)) / D(20), D(25))
    score = max(D(0), D(100) - worst * D("0.65") - tail).quantize(D("0.01"))
    return {
        "score": str(score),
        "coverage": str((D(100) * min(assessed_assets, asset_count) / asset_count).quantize(D("0.01"))),
        "reason": "100 - 0.65 × highest open risk - min(25, total open risk / asset count / 20)",
        "version": "shield-posture-1",
    }
