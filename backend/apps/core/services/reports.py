import csv
import hashlib
import io
import json
from collections import Counter
from html import escape
from django.utils import timezone
from apps.accounts.permissions import require
from apps.core.models import (
    Asset,
    Finding,
    Incident,
    EmailAnalysis,
    Endpoint,
    Report,
    ComplianceAssessment,
    SecurityScoreSnapshot,
    ScanJob,
    PhishingCampaign,
)
from apps.core.audit import record

KINDS = {
    "EXECUTIVE": "Executive security report",
    "TECHNICAL": "Technical vulnerability report",
    "ASSET": "Asset risk report",
    "ENDPOINT": "Endpoint security report",
    "WEB": "Web application security report",
    "PHISHING": "Phishing risk report",
    "AWARENESS": "Security awareness report",
    "TLS": "TLS certificate report",
    "COMPLIANCE": "Compliance readiness report",
    "MONTHLY": "Monthly security summary",
}

KIND_PERMISSIONS = {
    "EXECUTIVE": {
        "finding.read",
        "asset.read",
        "incident.read",
        "endpoint.read",
        "phishing.read",
        "compliance.read",
        "scan.read",
    },
    "MONTHLY": {
        "finding.read",
        "asset.read",
        "incident.read",
        "endpoint.read",
        "phishing.read",
        "compliance.read",
        "scan.read",
    },
    "TECHNICAL": {"finding.read", "asset.read", "scan.read"},
    "ASSET": {"asset.read", "finding.read"},
    "WEB": {"asset.read", "finding.read", "scan.read"},
    "ENDPOINT": {"endpoint.read"},
    "PHISHING": {"phishing.read"},
    "AWARENESS": {"phishing.read"},
    "TLS": {"asset.read"},
    "COMPLIANCE": {"compliance.read"},
}


def allowed_kinds(org, user):
    from apps.accounts.permissions import allows

    return [kind for kind in KINDS if all(allows(user, org, p) for p in KIND_PERMISSIONS[kind])]


def authorize_report(report, user):
    require(user, report.organization, "report.read")
    for permission in KIND_PERMISSIONS.get(report.kind, {"settings.manage"}):
        require(user, report.organization, permission)


def create_report(org, user, kind):
    require(user, org, "report.create")
    if kind not in KINDS:
        raise ValueError("Unknown report type.")
    for permission in KIND_PERMISSIONS[kind]:
        require(user, org, permission)
    findings = []
    if kind in {"EXECUTIVE", "MONTHLY", "TECHNICAL", "ASSET", "WEB"}:
        qs = Finding.objects.for_org(org).select_related("asset", "cve")
        if kind == "WEB":
            qs = qs.filter(source__in=["BUILTIN", "ZAP", "BURP"])
        findings = list(qs[:5000])
    score = (
        SecurityScoreSnapshot.objects.for_org(org).order_by("-created_at").first()
        if kind in {"EXECUTIVE", "MONTHLY", "TECHNICAL", "ASSET", "WEB"}
        else None
    )
    data = {
        "organization": org.name,
        "generated_at": timezone.now().isoformat(),
        "kind": kind,
        "title": KINDS[kind],
        "security_score": str(score.score) if score and score.score is not None else "Not measured",
        "coverage": str(score.coverage) if score else "0",
        "scope": [],
        "severity_counts": dict(Counter(f.severity for f in findings)),
        "findings": [
            {
                "id": str(f.pk),
                "asset": f.asset.name,
                "title": f.title,
                "source": f.source,
                "cve": f.cve.cve_id if f.cve else "",
                "severity": f.severity,
                "risk": str(f.risk_score),
                "status": f.status,
                "recommendation": f.recommendation,
                "evidence": f.evidence,
                "demo": f.is_demo,
            }
            for f in findings
        ],
        "incidents": [],
        "endpoints": [],
        "emails": [],
        "compliance": [],
        "awareness": [],
        "scans": [],
        "certificates": [],
        "limitations": [
            "Point-in-time evidence from the stated authorized scope; this report is not a guarantee of security.",
            "Seeded demonstration findings are explicitly labelled and excluded from the measured security score.",
            "Missing integrations and unassessed assets create coverage gaps. No findings does not establish absence of vulnerabilities.",
            "Compliance entries are readiness assessments, not certification. SMTP acceptance does not prove inbox delivery.",
            "Exports are capped at 5,000 records per section and 200 recent assessments. Monthly reports are current snapshots, not billing-period statements.",
        ],
    }
    if kind in {"EXECUTIVE", "MONTHLY", "TECHNICAL", "ASSET", "WEB", "TLS"}:
        data["scope"] = [
            {
                "name": a.name,
                "target": a.url or a.hostname or a.ip or a.network_range,
                "state": a.state,
                "environment": a.environment,
            }
            for a in Asset.objects.for_org(org)[:5000]
        ]
    if kind in {"EXECUTIVE", "MONTHLY"}:
        data["incidents"] = list(Incident.objects.for_org(org).values("title", "severity", "status")[:5000])
    if kind in {"EXECUTIVE", "MONTHLY", "ENDPOINT"}:
        data["endpoints"] = list(
            Endpoint.objects.for_org(org).values("name", "os", "status", "agent_version")[:5000]
        )
    if kind in {"EXECUTIVE", "MONTHLY", "PHISHING"}:
        data["emails"] = list(
            EmailAnalysis.objects.for_org(org).values("subject", "classification", "risk", "analyst_verdict")[
                :5000
            ]
        )
    if kind in {"EXECUTIVE", "MONTHLY", "COMPLIANCE"}:
        data["compliance"] = [
            {"control": str(x.control), "state": x.state, "evidence": x.evidence}
            for x in ComplianceAssessment.objects.for_org(org).select_related("control")[:5000]
        ]
    if kind in {"EXECUTIVE", "MONTHLY", "AWARENESS"}:
        data["awareness"] = [
            {
                "name": c.name,
                "state": c.state,
                "recipients": c.recipients.count(),
                "smtp_accepted": c.recipients.filter(delivery_state="ACCEPTED_BY_SMTP").count(),
                "clicked": c.recipients.filter(clicked_at__isnull=False).count(),
                "completed": c.recipients.filter(completed_at__isnull=False).count(),
            }
            for c in PhishingCampaign.objects.for_org(org)[:5000]
        ]
    if kind in {"EXECUTIVE", "MONTHLY", "TECHNICAL", "WEB"}:
        data["scans"] = [
            {"asset": x.asset.name, "profile": x.profile.name, "state": x.state, "summary": x.summary}
            for x in ScanJob.objects.for_org(org).select_related("asset", "profile")[:200]
        ]
    if kind == "TLS":
        from apps.core.models import CertificateMonitor

        data["certificates"] = [
            {
                "asset": c.asset.name,
                "issuer": c.issuer,
                "valid": c.valid,
                "expires": c.expires_at.isoformat() if c.expires_at else "Unknown",
                "fingerprint": c.fingerprint,
            }
            for c in CertificateMonitor.objects.for_org(org).select_related("asset")[:5000]
        ]
    digest = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    report = Report.objects.create(
        organization=org, title=KINDS[kind], kind=kind, generated_by=user, snapshot=data, sha256=digest
    )
    record(org, user, "report.generated", report, {"sha256": digest})
    return report


def csv_safe(value):
    value = str(value if value is not None else "")
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")) else value


def export_rows(report):
    section = {
        "PHISHING": "emails",
        "ENDPOINT": "endpoints",
        "COMPLIANCE": "compliance",
        "AWARENESS": "awareness",
        "TLS": "certificates",
    }.get(report.kind, "findings")
    rows = report.snapshot.get(section, [])
    defaults = {
        "emails": ["subject", "classification", "risk", "analyst_verdict"],
        "endpoints": ["name", "os", "status", "agent_version"],
        "compliance": ["control", "state", "evidence"],
        "awareness": ["name", "state", "recipients", "smtp_accepted", "clicked", "completed"],
        "certificates": ["asset", "issuer", "valid", "expires", "fingerprint"],
        "findings": [
            "id",
            "asset",
            "title",
            "source",
            "cve",
            "severity",
            "risk",
            "status",
            "demo",
            "recommendation",
        ],
    }
    return section, defaults[section], rows


def export_csv(report):
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    _, columns, rows = export_rows(report)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([csv_safe(row.get(c, "")) for c in columns])
    return stream.getvalue().encode("utf-8-sig")


def export_xlsx(report):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter

    section, cols, items = export_rows(report)
    wb = Workbook()
    ws = wb.active
    ws.title = section.title()
    ws.append(cols)
    for item in items:
        ws.append([csv_safe(item.get(c, "")) for c in cols])
    for cell in ws[1]:
        cell.font = Font(color="FFFFFF", bold=True)
        cell.fill = PatternFill("solid", fgColor="162B48")
    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, vertical="top")
    for i in range(1, len(cols) + 1):
        ws.column_dimensions[get_column_letter(i)].width = (
            42 if cols[i - 1] in {"title", "recommendation", "evidence", "subject"} else 24
        )
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    meta = wb.create_sheet("Scope and limitations")
    meta.append(["Organization", csv_safe(report.snapshot["organization"])])
    meta.append(["Generated", report.snapshot["generated_at"]])
    meta.append(["Snapshot SHA-256", report.sha256])
    for item in report.snapshot["limitations"]:
        meta.append([csv_safe(item)])
    output = io.BytesIO()
    wb.save(output)
    return output.getvalue()


def export_pdf(report):
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4

    data = report.snapshot
    out = io.BytesIO()
    styles = getSampleStyleSheet()
    styles.add(
        ParagraphStyle(
            name="BodyShield",
            fontName="Helvetica",
            fontSize=9,
            leading=14,
            textColor=colors.HexColor("#20354e"),
            spaceAfter=8,
        )
    )
    styles.add(
        ParagraphStyle(name="SmallShield", fontSize=8, leading=11, textColor=colors.HexColor("#425775"))
    )

    def p(value, style="BodyShield"):
        return Paragraph(escape(str(value)).replace("\n", "<br/>"), styles[style])

    story = [
        p("DIGITAL PORTAL OFFICIAL  /  DPO SHIELD", "SmallShield"),
        Spacer(1, 18),
        p(data["title"], "Title"),
        p(data["organization"], "Heading2"),
        p("Generated " + data["generated_at"]),
        Spacer(1, 12),
        p("Security posture", "Heading2"),
        p(f"Measured score: {data['security_score']} / 100. Assessment coverage: {data['coverage']}%."),
        p(
            "This is a scoped evidence report. Unmeasured controls and unconnected engines remain coverage gaps."
        ),
        p("Authorized scope", "Heading2"),
    ]
    rows = [[p("Asset", "SmallShield"), p("Environment", "SmallShield"), p("Authorization", "SmallShield")]]
    rows += [[p(x["name"]), p(x["environment"]), p(x["state"])] for x in data["scope"]]
    table = Table(rows, colWidths=[240, 100, 150], repeatRows=1, hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e6edf5")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#d4dfea")),
            ]
        )
    )
    story += [table, Spacer(1, 15)]
    kind = report.kind
    if kind in {"EXECUTIVE", "TECHNICAL", "ASSET", "WEB", "MONTHLY"}:
        story.append(p("Prioritized observations", "Heading2"))
        for f in data["findings"]:
            if kind == "WEB" and f["source"] not in {"BUILTIN", "ZAP", "BURP"}:
                continue
            story.append(
                KeepTogether(
                    [
                        p(("DEMO EXAMPLE - " if f["demo"] else "") + f["title"], "Heading3"),
                        p(f"{f['asset']} | {f['severity']} | Risk {f['risk']} | {f['status']}"),
                        p(f"Finding: {f['id']} | Source: {f['source']} | {f['cve']}", "SmallShield"),
                    ]
                )
            )
            story.append(
                p(f["recommendation"] or "Review the observation and document the remediation plan.")
            )
            if kind == "TECHNICAL":
                story.append(p(f["evidence"][:3000], "SmallShield"))
    sections = {
        "PHISHING": ("Email analysis", data["emails"]),
        "ENDPOINT": ("Endpoint health", data["endpoints"]),
        "COMPLIANCE": ("Readiness assessment", data["compliance"]),
        "AWARENESS": ("Training outcomes", data["awareness"]),
        "TLS": ("TLS certificates", data["certificates"]),
    }
    if kind in sections:
        title, items = sections[kind]
        story.append(p(title, "Heading2"))
        for item in items:
            story.append(p("\n".join(f"{k.replace('_', ' ').title()}: {v}" for k, v in item.items())))
        if not items:
            story.append(p("No evidence is available for this report's scope."))
    story.append(p("Limitations and interpretation", "Heading2"))
    story.extend(p(x) for x in data["limitations"])

    def footer(canvas, doc):
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(42, 25, "DPO Shield | Confidential | " + str(report.pk)[:8])
        canvas.drawRightString(A4[0] - 42, 25, f"Page {doc.page}")

    SimpleDocTemplate(
        out,
        pagesize=A4,
        rightMargin=42,
        leftMargin=42,
        topMargin=42,
        bottomMargin=42,
        title=data["title"],
        author="Digital Portal Official",
    ).build(story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()
