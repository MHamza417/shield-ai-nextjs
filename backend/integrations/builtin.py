from datetime import datetime, timezone
from hashlib import sha256
import ssl
from shield_domain.network import fetch

HEADERS = {
    "content-security-policy": (
        "Content Security Policy is missing",
        "Define a restrictive CSP based on the application's required resources.",
        "4.0",
    ),
    "x-content-type-options": (
        "MIME sniffing protection is missing",
        "Return X-Content-Type-Options: nosniff.",
        "2.0",
    ),
    "referrer-policy": (
        "Referrer policy is missing",
        "Use a suitable Referrer-Policy such as strict-origin-when-cross-origin.",
        "2.0",
    ),
    "permissions-policy": (
        "Browser permission policy is missing",
        "Explicitly restrict unused browser capabilities.",
        "1.0",
    ),
}


def posture(target, internal_allowlist=()):
    result = fetch(target, internal_allowlist=internal_allowlist)
    headers = result["headers"]
    findings = []
    for name, (title, fix, cvss) in HEADERS.items():
        if name not in headers:
            findings.append(
                {
                    "issue_key": "header:" + name,
                    "title": title,
                    "description": "Observed on the assessed response only. Headers alone do not establish security.",
                    "cvss": cvss,
                    "location": "/",
                    "evidence": f"HTTP {result['status']}; response header {name} absent.",
                    "recommendation": fix,
                }
            )
    if target.startswith("https://") and "strict-transport-security" not in headers:
        findings.append(
            {
                "issue_key": "header:hsts",
                "title": "HTTPS strict transport policy is missing",
                "cvss": "4.0",
                "location": "/",
                "recommendation": "Review HTTPS coverage before enabling HSTS.",
                "evidence": "No HSTS header on the assessed HTTPS response.",
            }
        )
    if (
        not headers.get("x-frame-options")
        and "frame-ancestors" not in headers.get("content-security-policy", "").lower()
    ):
        findings.append(
            {
                "issue_key": "header:frame-protection",
                "title": "Frame embedding policy is missing",
                "cvss": "3.0",
                "location": "/",
                "evidence": "Neither X-Frame-Options nor CSP frame-ancestors observed.",
                "recommendation": "Configure frame-ancestors in CSP for this application.",
            }
        )
    cookie = headers.get("set-cookie", "")
    if cookie and (
        "httponly" not in cookie.lower() or (target.startswith("https://") and "secure" not in cookie.lower())
    ):
        findings.append(
            {
                "issue_key": "cookie:flags",
                "title": "Review observed cookie security attributes",
                "cvss": "3.0",
                "location": "/",
                "evidence": "An observed cookie is missing a recommended flag. Cookie values were not retained.",
                "recommendation": "Apply Secure, HttpOnly, and an appropriate SameSite policy to sensitive cookies.",
            }
        )
    cert = result.get("certificate") or {}
    expires = None
    if cert.get("notAfter"):
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        days = (expires - datetime.now(timezone.utc)).days
        if days <= 30:
            findings.append(
                {
                    "issue_key": "tls:expiry",
                    "title": "TLS certificate expires soon",
                    "cvss": "7.0" if days <= 7 else "4.0",
                    "evidence": f"Certificate expires {expires.isoformat()} ({days} days).",
                    "recommendation": "Renew the certificate and verify automated renewal.",
                }
            )
    return {
        "findings": findings,
        "summary": {
            "http_status": result["status"],
            "response_ms": result["elapsed_ms"],
            "content_sha256": sha256(result["body"]).hexdigest(),
            "addresses": result["addresses"],
            "headers_present": list(headers),
            "certificate": cert,
            "expires_at": expires.isoformat() if expires else None,
            "redirect_followed": False,
            "scope": "Single response; no crawling, exploitation or authentication.",
        },
    }
