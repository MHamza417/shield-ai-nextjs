"""Bounded, inert MIME analysis. Never visit URLs or execute attachments."""

from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import PurePath
from urllib.parse import urlsplit
import re
import unicodedata

MAX_EMAIL = 10 * 1024 * 1024
MAX_PARTS = 80
UNSAFE_EXTENSIONS = {
    ".exe",
    ".scr",
    ".js",
    ".vbs",
    ".ps1",
    ".bat",
    ".cmd",
    ".hta",
    ".lnk",
    ".iso",
    ".dll",
    ".msi",
    ".jar",
    ".docm",
    ".xlsm",
}


class EmailRejected(ValueError):
    pass


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.links.extend(v for k, v in attrs if k == "href" and v)


def domain(address):
    address = parseaddr(str(address))[1]
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


def url_indicator(url):
    try:
        p = urlsplit(url)
        host = (p.hostname or "").lower()
    except ValueError:
        return {"value": url[:2048], "domain": "", "signals": ["malformed_url"]}
    signals = []
    if p.scheme not in {"http", "https"}:
        signals.append("non_web_scheme")
    if p.username is not None:
        signals.append("embedded_credentials")
    if "xn--" in host or any(ord(c) > 127 for c in host):
        signals.append("internationalized_hostname_review")
    if re.search(r"verify|password|billing|signin|account.*suspend", p.path + "?" + p.query, re.I):
        signals.append("account_action_language")
    if re.fullmatch(r"[0-9.]+", host):
        signals.append("ip_literal")
    return {"value": url[:2048], "domain": host[:253], "signals": signals}


def analyze(raw, *, trusted_authserv_ids=()):
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_EMAIL:
        raise EmailRejected("Upload must contain 1 byte to 10 MiB of RFC 5322 email.")
    if (
        b"\x00" in raw[:4096]
        or b"\n" not in raw
        or not re.search(rb"(?im)^(from|subject|received):", raw[:65536])
    ):
        raise EmailRejected("File does not contain recognizable email headers.")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    parts = list(msg.walk())
    if len(parts) > MAX_PARTS:
        raise EmailRejected("MIME part limit exceeded.")
    text = []
    urls = []
    attachments = []
    signals = []
    sender = domain(msg.get("From", ""))
    reply = domain(msg.get("Reply-To", ""))
    if reply and reply != sender:
        signals.append("reply_to_domain_mismatch")
    if "xn--" in sender or any(ord(c) > 127 for c in sender):
        signals.append("internationalized_sender_review")
    auth = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "trusted": False}
    assertions = []
    for h in msg.get_all("Authentication-Results", []):
        h = str(h)
        authserv = h.split(";", 1)[0].strip().split()[0] if h.strip() else ""
        values = {
            k: v.lower()
            for k, v in re.findall(
                r"\b(spf|dkim|dmarc)=(pass|fail|softfail|neutral|none|temperror|permerror)\b", h, re.I
            )
        }
        assertions.append({"authserv_id": authserv, "results": values})
        if authserv in trusted_authserv_ids:
            auth.update(values)
            auth["trusted"] = True
    if not auth["trusted"]:
        signals.append("authentication_headers_untrusted")
    elif any(auth[k] in {"fail", "softfail", "permerror"} for k in ("spf", "dkim", "dmarc")):
        signals.append("authentication_failure")
    for part in parts:
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True) or b""
        if len(payload) > MAX_EMAIL:
            raise EmailRejected("Decoded attachment limit exceeded.")
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            filename = (
                unicodedata.normalize("NFKC", str(filename or "attachment.bin"))
                .replace("\\", "/")
                .split("/")[-1][:180]
            )
            ext = PurePath(filename.lower()).suffix
            unsafe = ext in UNSAFE_EXTENSIONS or payload.startswith((b"MZ", b"\x7fELF"))
            if unsafe:
                signals.append("unsafe_attachment")
            attachments.append(
                {
                    "filename": filename,
                    "mime": part.get_content_type(),
                    "size": len(payload),
                    "sha256": sha256(payload).hexdigest(),
                    "unsafe": unsafe,
                    "quarantine": True,
                    "data": payload,
                }
            )
        elif part.get_content_type() in {"text/plain", "text/html"}:
            try:
                body = payload.decode(part.get_content_charset() or "utf-8", errors="replace")[:200000]
            except LookupError:
                body = payload.decode("utf-8", errors="replace")[:200000]
            text.append(body)
            urls.extend(re.findall(r"https?://[^\s<>\"']{1,2048}", body))
            if part.get_content_type() == "text/html":
                parser = LinkParser()
                parser.feed(body)
                urls.extend(parser.links)
    subject = str(msg.get("Subject", ""))[:998]
    if re.search(
        r"urgent|immediately|suspend|verify your|within 24|payment overdue",
        subject + " " + " ".join(text),
        re.I,
    ):
        signals.append("urgency_language")
    indicators = [url_indicator(u) for u in dict.fromkeys(urls)][:100]
    if any(i["signals"] for i in indicators):
        signals.append("suspicious_url_structure")
    weights = {
        "reply_to_domain_mismatch": 15,
        "internationalized_sender_review": 10,
        "authentication_failure": 25,
        "unsafe_attachment": 45,
        "urgency_language": 10,
        "suspicious_url_structure": 15,
    }
    risk = min(100, sum(weights.get(s, 0) for s in set(signals)))
    label = (
        "MALICIOUS_LIKELY"
        if risk >= 75
        else "HIGH_RISK"
        if risk >= 45
        else "SUSPICIOUS"
        if risk >= 15
        else "LOW"
    )
    fp = sha256(
        (
            sender
            + "|"
            + re.sub(r"\d+", "#", subject.lower())
            + "|"
            + "|".join(sorted({i["domain"] for i in indicators}))
        ).encode()
    ).hexdigest()
    return {
        "subject": subject,
        "sender": str(msg.get("From", ""))[:998],
        "sender_domain": sender,
        "reply_to": str(msg.get("Reply-To", ""))[:998],
        "return_path": str(msg.get("Return-Path", ""))[:998],
        "received": [str(x)[:2000] for x in msg.get_all("Received", [])][:20],
        "authentication": auth,
        "unverified_authentication_assertions": assertions[:20],
        "signals": sorted(set(signals)),
        "urls": indicators,
        "attachments": attachments,
        "risk": risk,
        "classification": label,
        "campaign_fingerprint": fp,
        "limitations": [
            "Heuristic assessment, not proof of maliciousness.",
            "URLs were not fetched.",
            "Uploaded authentication headers are untrusted unless matched to an explicitly trusted mail gateway.",
        ],
    }
