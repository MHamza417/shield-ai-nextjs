import hashlib
import json
import secrets
from datetime import timedelta
from functools import wraps
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError, PermissionDenied
from django.core.paginator import Paginator
from django.core.cache import cache
from django.db import transaction, connection
from django.db.models import Q, Count
from django.db.models.functions import TruncDate
from django.http import HttpResponse, JsonResponse, FileResponse
from django.shortcuts import redirect, get_object_or_404
from apps.dashboard.presentation import render
from django.urls import reverse
from django.utils import timezone
from django.utils.text import slugify
from django.views.decorators.http import require_POST
from django.views.decorators.csrf import csrf_exempt
from apps.core import models as m
from apps.accounts.models import User
from apps.accounts.permissions import require, allows
from apps.core.audit import record
from apps.core.services import (
    assets as asset_service,
    scans as scan_service,
    findings as finding_service,
    incidents as incident_service,
    phishing as phishing_service,
    reports as report_service,
    integrations as integration_service,
)
from shield_domain.workflow import PolicyError
from integrations.base import ConnectorError
from .forms import AssetForm, ScanForm, IncidentForm, EmailForm, IntegrationForm, CampaignForm, TeamForm


def page(permission=None):
    def decorator(func):
        @wraps(func)
        @login_required
        def wrapper(request, *args, **kwargs):
            if not request.organization:
                return redirect("onboarding")
            if permission:
                require(request.user, request.organization, permission)
            try:
                return func(request, *args, **kwargs)
            except (ValidationError, PolicyError, ConnectorError, ValueError) as exc:
                error = " ".join(exc.messages) if isinstance(exc, ValidationError) else str(exc)
                if request.headers.get("X-Shield-UI") == "1":
                    # Keep the React form open, including POST-only action URLs.
                    return JsonResponse({"error": error}, status=400)
                messages.error(request, error)
                return redirect(request.path)

        return wrapper

    return decorator


def form_page(request, form, title, description):
    return render(request, "dashboard/form.html", {"form": form, "title": title, "description": description})


@page()
def overview(request):
    org = request.organization
    if not allows(request.user, org, "dashboard.read"):
        return redirect("report_phishing")
    if not allows(request.user, org, "finding.read"):
        return redirect("phishing")
    if not allows(request.user, org, "incident.read"):
        return redirect("compliance")
    findings = m.Finding.objects.for_org(org)
    open_findings = findings.exclude(status__in=["VERIFIED_FIXED", "FALSE_POSITIVE"])
    all_assets = m.Asset.objects.for_org(org)
    incidents = m.Incident.objects.for_org(org).exclude(status__in=["RESOLVED", "CLOSED"])
    endpoints = m.Endpoint.objects.for_org(org)
    email = m.EmailAnalysis.objects.for_org(org)
    snapshots = m.SecurityScoreSnapshot.objects.for_org(org).order_by("-created_at")
    score = snapshots.first()
    stats = [
        {
            "label": "Critical findings",
            "value": open_findings.filter(severity="CRITICAL").count(),
            "icon": "shield-alert",
            "tone": "danger",
            "href": "/findings/?severity=CRITICAL",
        },
        {
            "label": "Authorized assets",
            "value": all_assets.filter(state="SCAN_AUTHORIZED").count(),
            "icon": "boxes",
            "tone": "teal",
            "href": "/assets/",
        },
        {
            "label": "Active incidents",
            "value": incidents.count(),
            "icon": "siren",
            "tone": "amber",
            "href": "/incidents/",
        },
        {
            "label": "Phishing reports",
            "value": email.count(),
            "icon": "mail-warning",
            "tone": "blue",
            "href": "/phishing/",
        },
    ]
    severity = [
        {"name": name.title(), "count": open_findings.filter(severity=name).count(), "class": name.lower()}
        for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
    ]
    daily_counts = {row["day"]: row["total"] for row in findings.filter(
        first_seen__gte=timezone.now() - timedelta(days=14)
    ).annotate(day=TruncDate("first_seen")).values("day").annotate(total=Count("id"))}
    days = []
    for i in range(13, -1, -1):
        date = timezone.localdate() - timedelta(days=i)
        days.append({"date": date.strftime("%d %b"), "count": daily_counts.get(date, 0)})
    max_trend = max([x["count"] for x in days] + [1])
    for index, day in enumerate(days):
        day.update(
            x=index * 40 + 15, height=110 * day["count"] / max_trend, y=120 - 110 * day["count"] / max_trend
        )
    return render(
        request,
        "dashboard/overview.html",
        {
            "title": "Security overview",
            "stats": stats,
            "score": score,
            "previous_score": list(snapshots[1:2])[0] if snapshots[1:2] else None,
            "severity": severity,
            "finding_count": open_findings.count(),
            "top_findings": open_findings.select_related("asset")[:6],
            "recent_activity": m.AuditLog.objects.for_org(org).select_related("actor")[:5],
            "integrations": m.Integration.objects.for_org(org),
            "recent_scans": m.ScanJob.objects.for_org(org).select_related("asset", "profile")[:4],
            "days": days,
            "max_trend": max_trend,
            "endpoints_online": endpoints.filter(status="ONLINE").count(),
            "endpoints_offline": endpoints.exclude(status="ONLINE").count(),
            "asset_count": all_assets.count(),
            "onboarding_complete": all_assets.filter(state="SCAN_AUTHORIZED").exists(),
            "can_scan": allows(request.user, org, "scan.run"),
        },
    )


@page("asset.read")
def assets(request):
    rows = m.Asset.objects.for_org(request.organization)
    q = request.GET.get("q", "")[:200]
    if q:
        rows = rows.filter(Q(name__icontains=q) | Q(hostname__icontains=q) | Q(ip__icontains=q))
    return render(
        request,
        "dashboard/assets.html",
        {
            "title": "Asset inventory",
            "assets": Paginator(rows, 25).get_page(request.GET.get("page")),
            "q": q,
            "can_add": allows(request.user, request.organization, "asset.write"),
        },
    )


@page("asset.write")
def asset_add(request):
    form = AssetForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        data = dict(form.cleaned_data)
        item = asset_service.create_asset(request.organization, request.user, data)
        messages.success(request, "Asset added. Verify ownership before authorizing assessments.")
        return redirect("asset_detail", pk=item.pk)
    return form_page(
        request,
        form,
        "Add an asset",
        "Register the target and its business context. Scanning remains locked until ownership and scope are approved.",
    )


@page("asset.read")
def asset_detail(request, pk):
    asset = get_object_or_404(m.Asset, organization=request.organization, pk=pk)
    if request.method == "POST":
        action = request.POST.get("action")
        if action == "verify":
            item = asset_service.verify_asset(
                asset, request.user, request.POST.get("method", "DNS"), request.POST.get("evidence", "")
            )
            (messages.success if item.successful else messages.error)(
                request,
                "Ownership verified."
                if item.successful
                else "Verification did not match. Check your token and DNS/file setup.",
            )
        elif action == "authorize":
            asset_service.authorize_asset(
                asset,
                request.user,
                request.POST.getlist("profiles"),
                request.POST.get("evidence", ""),
                request.POST.get("days", 30),
                request.POST.get("enhanced") == "on",
            )
            messages.success(request, "Time-limited assessment scope authorized.")
        elif action == "revoke":
            asset_service.revoke_asset(asset, request.user)
            messages.success(request, "Authorization revoked and active scans marked for cancellation.")
        elif action == "monitor":
            require(request.user, request.organization, "monitor.manage")
            m.UptimeMonitor.objects.update_or_create(
                organization=request.organization, asset=asset, defaults={"enabled": True}
            )
            messages.success(
                request, "Monitoring enabled; checks require valid passive assessment authorization."
            )
        elif action == "domain-posture":
            require(request.user, request.organization, "asset.write")
            from apps.core.services.monitoring import domain_posture

            domain_posture(asset, request.POST.get("selector", ""))
            messages.success(request, "Email-domain DNS posture refreshed.")
        return redirect("asset_detail", pk=asset.pk)
    return render(
        request,
        "dashboard/asset_detail.html",
        {
            "title": asset.name,
            "asset": asset,
            "profiles": m.ScanProfile.objects.filter(enabled=True),
            "authorizations": asset.authorizations.select_related("approved_by"),
            "findings": asset.findings.all()[:20],
            "scans": asset.scans.select_related("profile")[:10],
            "can_write": allows(request.user, request.organization, "asset.write"),
            "can_authorize": allows(request.user, request.organization, "asset.authorize"),
            "can_monitor": allows(request.user, request.organization, "monitor.manage"),
            "posture": m.EmailDomainPosture.objects.filter(asset=asset).first(),
        },
    )


@page("finding.read")
def findings(request):
    rows = m.Finding.objects.for_org(request.organization).select_related("asset", "assigned_to", "cve")
    for key in ("severity", "status", "source"):
        if request.GET.get(key):
            rows = rows.filter(**{key: request.GET[key]})
    q = request.GET.get("q", "")[:200]
    if q:
        rows = rows.filter(Q(title__icontains=q) | Q(cve__cve_id__icontains=q) | Q(asset__name__icontains=q))
    return render(
        request,
        "dashboard/findings.html",
        {
            "title": "Vulnerability management",
            "findings": Paginator(rows, 25).get_page(request.GET.get("page")),
            "q": q,
            "statuses": m.Finding._meta.get_field("status").choices,
        },
    )


@page("finding.read")
def finding_detail(request, pk):
    finding = get_object_or_404(
        m.Finding.objects.select_related("asset", "cve", "assigned_to"),
        organization=request.organization,
        pk=pk,
    )
    if request.method == "POST":
        action = request.POST.get("action")
        if action == "transition":
            scan = (
                get_object_or_404(
                    m.ScanJob,
                    organization=request.organization,
                    asset=finding.asset,
                    pk=request.POST["verification_scan"],
                )
                if request.POST.get("verification_scan")
                else None
            )
            finding_service.change_finding(
                finding, request.user, request.POST.get("status", ""), request.POST.get("note", ""), scan
            )
        elif action == "assign":
            require(request.user, request.organization, "finding.write")
            user = get_object_or_404(
                User,
                pk=request.POST.get("owner"),
                memberships__organization=request.organization,
                memberships__active=True,
            )
            plan = request.POST.get("plan", "").strip()
            if not plan:
                raise ValidationError("A remediation plan is required.")
            finding.assigned_to = user
            finding.save(update_fields=["assigned_to", "updated_at"])
            m.RemediationTask.objects.create(
                organization=request.organization,
                finding=finding,
                owner=user,
                plan=plan,
                due_at=finding.sla_deadline,
            )
            record(request.organization, request.user, "finding.assigned", finding, {"owner": str(user.pk)})
        elif action == "accept":
            expires = timezone.now() + timedelta(days=int(request.POST.get("days", "30")))
            finding_service.accept_risk(
                finding,
                request.user,
                request.POST.get("reason", ""),
                request.POST.get("controls", ""),
                expires,
            )
        messages.success(request, "Finding updated.")
        return redirect("finding_detail", pk=finding.pk)
    return render(
        request,
        "dashboard/finding_detail.html",
        {
            "title": finding.title,
            "finding": finding,
            "history": finding.history.select_related("actor"),
            "statuses": m.Finding._meta.get_field("status").choices,
            "members": m.OrganizationMembership.objects.filter(
                organization=request.organization, active=True
            ).select_related("user"),
            "can_write": allows(request.user, request.organization, "finding.write"),
            "can_approve": allows(request.user, request.organization, "finding.approve"),
            "verification_scans": m.ScanJob.objects.for_org(request.organization).filter(
                asset=finding.asset, state="COMPLETED", started_at__gt=finding.last_seen
            ),
            "tasks": finding.remediation_tasks.select_related("owner"),
        },
    )


@page("scan.read")
def scans(request):
    from apps.core.services.operations import schedule_assessment

    form = ScanForm(request.organization, request.POST or None)
    form.fields.pop("confirmed", None)
    form.fields["profile"].queryset = m.ScanProfile.objects.filter(enabled=True, intrusiveness="PASSIVE")
    if request.method == "POST":
        require(request.user, request.organization, "schedule.manage")
        if request.POST.get("action") == "disable-schedule":
            row = get_object_or_404(
                m.ScanSchedule, organization=request.organization, pk=request.POST.get("schedule")
            )
            row.enabled = False
            row.save()
            record(request.organization, request.user, "scan.schedule_disabled", row)
            messages.success(request, "Recurring assessment disabled.")
            return redirect("scans")
        if form.is_valid():
            schedule_assessment(
                request.organization,
                request.user,
                form.cleaned_data["asset"],
                form.cleaned_data["profile"],
                request.POST.get("interval_hours", 24),
            )
            messages.success(
                request, "Recurring passive assessment scheduled. Expired authorization will block execution."
            )
            return redirect("scans")
    return render(
        request,
        "dashboard/scans.html",
        {
            "title": "Authorized assessments",
            "schedule_form": form,
            "can_schedule": allows(request.user, request.organization, "schedule.manage"),
            "scans": Paginator(
                m.ScanJob.objects.for_org(request.organization).select_related("asset", "profile"), 25
            ).get_page(request.GET.get("page")),
            "can_scan": allows(request.user, request.organization, "scan.run"),
            "profiles": m.ScanProfile.objects.all(),
            "schedules": m.ScanSchedule.objects.for_org(request.organization).select_related(
                "asset", "profile"
            ),
        },
    )


@page("scan.run")
def scan_add(request):
    form = ScanForm(request.organization, request.POST or None)
    if request.method == "POST" and form.is_valid():
        d = form.cleaned_data
        scan_service.queue_scan(d["asset"], d["profile"], request.user, d["confirmed"])
        messages.success(request, "Assessment queued. Authorization will be checked again by the worker.")
        return redirect("scans")
    return form_page(
        request,
        form,
        "Start an authorized assessment",
        "Choose an approved asset and centrally controlled safety profile.",
    )


@page("scan.run")
@require_POST
def scan_cancel(request, pk):
    job = get_object_or_404(m.ScanJob, organization=request.organization, pk=pk)
    scan_service.cancel(job, request.user)
    messages.success(request, "Cancellation requested.")
    return redirect("scans")


@page("incident.read")
def incidents(request):
    return render(
        request,
        "dashboard/incidents.html",
        {
            "title": "Incident response",
            "incidents": m.Incident.objects.for_org(request.organization).select_related("owner"),
            "can_write": allows(request.user, request.organization, "incident.write"),
        },
    )


@page("incident.write")
def incident_add(request):
    form = IncidentForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        item = incident_service.create_incident(request.organization, request.user, **form.cleaned_data)
        return redirect("incident_detail", pk=item.pk)
    return form_page(
        request,
        form,
        "Open an incident",
        "Track investigation, containment, recovery and lessons learned in one timeline.",
    )


@page("incident.read")
def incident_detail(request, pk):
    incident = get_object_or_404(m.Incident, organization=request.organization, pk=pk)
    if request.method == "POST":
        require(request.user, request.organization, "incident.write")
        with transaction.atomic():
            for field in ("root_cause", "containment_notes", "remediation", "lessons_learned"):
                if field in request.POST:
                    setattr(incident, field, request.POST[field][:10000])
            incident.save()
            incident_service.update_incident(
                incident,
                request.user,
                request.POST.get("status", incident.status),
                request.POST.get("note", ""),
            )
        messages.success(request, "Investigation timeline updated.")
        return redirect("incident_detail", pk=incident.pk)
    return render(
        request,
        "dashboard/incident_detail.html",
        {
            "title": incident.title,
            "incident": incident,
            "timeline": incident.timeline.select_related("actor").order_by("-created_at"),
            "statuses": m.Incident._meta.get_field("status").choices,
            "can_write": allows(request.user, request.organization, "incident.write"),
        },
    )


@page("phishing.read")
def phishing(request):
    emails = m.EmailAnalysis.objects.for_org(request.organization)
    return render(
        request,
        "dashboard/phishing.html",
        {
            "title": "Phishing defense",
            "emails": Paginator(emails, 25).get_page(request.GET.get("page")),
            "total": emails.count(),
            "high": emails.filter(classification__in=["HIGH_RISK", "MALICIOUS_LIKELY"]).count(),
            "reviewed": emails.exclude(analyst_verdict="").count(),
            "campaigns": m.PhishingCampaign.objects.for_org(request.organization),
            "can_upload": allows(request.user, request.organization, "phishing.write"),
            "can_campaign": allows(request.user, request.organization, "awareness.manage"),
        },
    )


@page("phishing.write")
def report_phishing(request):
    form = EmailForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        item = phishing_service.upload_email(request.organization, request.user, form.cleaned_data["file"])
        messages.success(request, "Email received and quarantined for static analysis.")
        return (
            redirect("email_detail", pk=item.pk)
            if allows(request.user, request.organization, "phishing.read")
            else redirect("report_phishing")
        )
    return form_page(
        request,
        form,
        "Report a suspicious email",
        "Upload the original .eml message. Links are not opened and attachments are never executed.",
    )


@page("phishing.read")
def email_detail(request, pk):
    email = get_object_or_404(m.EmailAnalysis, organization=request.organization, pk=pk)
    if request.method == "POST":
        require(request.user, request.organization, "phishing.review")
        verdict = request.POST.get("verdict")
        if verdict not in {"BENIGN", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE"}:
            raise ValidationError("Choose a verdict.")
        email.analyst_verdict = verdict
        email.analyst_notes = request.POST.get("notes", "")[:10000]
        email.reviewed_by = request.user
        email.save()
        record(request.organization, request.user, "phishing.verdict", email, {"verdict": verdict})
        messages.success(request, "Analyst verdict recorded.")
        return redirect("email_detail", pk=pk)
    related = (
        m.EmailAnalysis.objects.for_org(request.organization)
        .filter(campaign_fingerprint=email.campaign_fingerprint)
        .exclude(pk=email.pk)
        if email.campaign_fingerprint
        else []
    )
    return render(
        request,
        "dashboard/email_detail.html",
        {
            "title": email.subject or "Email analysis",
            "email": email,
            "related": related,
            "can_review": allows(request.user, request.organization, "phishing.review"),
        },
    )


@page("phishing.review")
@require_POST
def attachment_download(request, pk):
    attachment = get_object_or_404(m.QuarantinedAttachment, organization=request.organization, pk=pk)
    if request.POST.get("confirm") != "yes":
        raise ValidationError("Confirm download of quarantined evidence.")
    record(request.organization, request.user, "phishing.attachment_downloaded", attachment)
    response = FileResponse(
        phishing_service.read_private(attachment.storage_path).open("rb"),
        as_attachment=True,
        filename=str(attachment.pk) + ".quarantined.bin",
        content_type="application/octet-stream",
    )
    response["X-Content-Type-Options"] = "nosniff"
    return response


@page("awareness.manage")
def campaign_add(request):
    form = CampaignForm(request.organization, request.POST or None)
    if request.method == "POST" and form.is_valid():
        d = form.cleaned_data
        item = phishing_service.create_campaign(
            request.organization, request.user, d["name"], d["email_domain"], [u.pk for u in d["recipients"]]
        )
        return redirect("campaign_detail", pk=item.pk)
    return form_page(
        request,
        form,
        "Create awareness training",
        "Only active members at a verified organization email domain may receive this exercise. Passwords are never collected.",
    )


@page("phishing.read")
def campaign_detail(request, pk):
    item = get_object_or_404(m.PhishingCampaign, organization=request.organization, pk=pk)
    if request.method == "POST":
        if request.POST.get("action") == "approve":
            phishing_service.approve_campaign(item, request.user)
        elif request.POST.get("action") == "launch":
            phishing_service.launch_campaign(item, request.user)
        return redirect("campaign_detail", pk=pk)
    return render(
        request,
        "dashboard/campaign.html",
        {
            "title": item.name,
            "campaign": item,
            "recipients": item.recipients.select_related("user"),
            "can_approve": allows(request.user, request.organization, "awareness.approve"),
            "can_manage": allows(request.user, request.organization, "awareness.manage"),
        },
    )


def training(request, token):
    row = get_object_or_404(
        m.PhishingCampaignRecipient.objects.select_related("campaign", "organization"),
        token_hash=hashlib.sha256(token.encode()).hexdigest(),
        campaign__state__in=["ACTIVE", "SENDING"],
        campaign__launched_at__gte=timezone.now() - timedelta(days=30),
    )
    if request.method == "POST":
        # Strict allowlist rejects password or arbitrary form fields; values are never logged or persisted.
        if set(request.POST) - {"csrfmiddlewaretoken", "action"}:
            return HttpResponse("This training does not accept credentials or personal data.", status=400)
        action = request.POST.get("action")
        if action in {"COMPLETED", "REPORTED", "SUPPRESSED"}:
            phishing_service.record_awareness(row, action)
    else:
        phishing_service.record_awareness(row, "CLICKED")
    response = render(request, "registration/training.html", {"recipient": row})
    response["Referrer-Policy"] = "no-referrer"
    response["Cache-Control"] = "no-store"
    return response


@page("report.read")
def reports(request):
    if request.method == "POST":
        report_service.create_report(
            request.organization, request.user, request.POST.get("kind", "EXECUTIVE")
        )
        messages.success(request, "Report snapshot generated.")
        return redirect("reports")
    return render(
        request,
        "dashboard/reports.html",
        {
            "title": "Reports & evidence",
            "reports": m.Report.objects.for_org(request.organization)
            .filter(kind__in=report_service.allowed_kinds(request.organization, request.user))
            .order_by("-created_at"),
            "kinds": report_service.allowed_kinds(request.organization, request.user),
            "can_create": allows(request.user, request.organization, "report.create"),
        },
    )


@page("report.read")
def report_download(request, pk, extension):
    item = get_object_or_404(m.Report, organization=request.organization, pk=pk)
    report_service.authorize_report(item, request.user)
    choices = {
        "pdf": (report_service.export_pdf, "application/pdf"),
        "csv": (report_service.export_csv, "text/csv"),
        "xlsx": (
            report_service.export_xlsx,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ),
    }
    if extension not in choices:
        raise ValidationError("Unsupported report format.")
    method, mime = choices[extension]
    response = HttpResponse(method(item), content_type=mime)
    response["Content-Disposition"] = f'attachment; filename="Shield-{item.pk}.{extension}"'
    record(request.organization, request.user, "report.downloaded", item, {"format": extension})
    return response


@page("integration.manage")
def integrations(request):
    return render(
        request,
        "dashboard/integrations.html",
        {
            "title": "Security integrations",
            "integrations": m.Integration.objects.for_org(request.organization),
            "worker_heartbeat": cache.get("worker:heartbeat"),
            "feeds": m.FeedState.objects.all(),
        },
    )


@page("integration.manage")
def integration_add(request):
    form = IntegrationForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        d = form.cleaned_data
        integration_service.save_integration(
            request.organization,
            request.user,
            d["kind"],
            d["name"],
            d["endpoint"],
            d["credentials"] or {},
            d["config"] or {},
            d["enabled"],
        )
        messages.success(request, "Configuration encrypted and submitted for platform approval.")
        return redirect("integrations")
    return form_page(
        request,
        form,
        "Configure an integration",
        "Credentials are write-only and encrypted. Operator review protects the management network and enforces tenant scope.",
    )


@page("integration.manage")
@require_POST
def integration_action(request, pk):
    item = get_object_or_404(m.Integration, organization=request.organization, pk=pk)
    if request.POST.get("action") == "approve":
        integration_service.approve_integration(item, request.user)
        messages.success(request, "Integration approved.")
    elif request.POST.get("action") == "sync":
        if item.kind != "WAZUH":
            raise ValidationError("Asset synchronization on this page is available for Wazuh.")
        if not item.enabled or not item.approved:
            raise ValidationError("Enable this integration and obtain platform approval before synchronization.")
        from apps.core.tasks import sync_endpoint_integration

        sync_endpoint_integration.delay(str(item.pk))
        messages.success(request, "Wazuh synchronization requested. Refresh this page to check its status.")
    else:
        result = integration_service.health(item, request.user)
        messages.info(request, "Connection state: " + result["status"])
    return redirect("integrations")


@page("team.manage")
def team(request):
    if request.method == "POST" and request.POST.get("action") == "membership":
        from apps.core.services.operations import change_membership

        row = get_object_or_404(
            m.OrganizationMembership, organization=request.organization, pk=request.POST.get("member")
        )
        change_membership(
            request.organization,
            request.user,
            row,
            request.POST.get("role"),
            request.POST.get("active") == "on",
        )
        messages.success(request, "Membership updated.")
        return redirect("team")
    form = TeamForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        d = form.cleaned_data
        if d["role"] == "OWNER" and request.membership.role != "OWNER" and not request.user.is_superuser:
            raise PermissionDenied("Only an owner can appoint another owner.")
        if User.objects.filter(email=d["email"].lower()).exists():
            raise ValidationError(
                "Existing user accounts must be added by a platform administrator; their password is never reset by this form."
            )
        validate_password(d["temporary_password"], User(email=d["email"], first_name=d["first_name"]))
        with transaction.atomic():
            user = User.objects.create_user(d["email"], d["temporary_password"], first_name=d["first_name"])
            m.OrganizationMembership.objects.create(
                organization=request.organization, user=user, role=d["role"]
            )
            record(request.organization, request.user, "team.user_added", user, {"role": d["role"]})
        messages.success(request, "Team member created. Their first login requires MFA enrollment.")
        return redirect("team")
    return render(
        request,
        "dashboard/team.html",
        {
            "title": "Team & access",
            "roles": [(r, r.replace("_", " ").title()) for r in m.ROLES if r != "PLATFORM_OPERATIONS"],
            "form": form,
            "members": m.OrganizationMembership.objects.filter(
                organization=request.organization
            ).select_related("user"),
        },
    )


@page("settings.manage")
def settings_page(request):
    org = request.organization
    if request.method == "POST":
        action = request.POST.get("action")
        if action == "pause":
            org.scan_paused = not org.scan_paused
            org.save(update_fields=["scan_paused", "updated_at"])
            if org.scan_paused:
                m.ScanJob.objects.for_org(org).filter(state__in=["QUEUED", "RUNNING"]).update(
                    cancel_requested=True
                )
            record(org, request.user, "organization.scan_pause_changed", metadata={"paused": org.scan_paused})
        elif action == "global-pause":
            if not request.user.is_superuser:
                raise PermissionDenied()
            policy, _ = m.PlatformPolicy.objects.get_or_create(pk=1)
            policy.scan_paused = not policy.scan_paused
            policy.save()
            if policy.scan_paused:
                m.ScanJob.objects.filter(state__in=["QUEUED", "RUNNING"]).update(cancel_requested=True)
            record(org, request.user, "platform.scan_pause_changed", metadata={"paused": policy.scan_paused})
        elif action == "policy":
            mode = request.POST.get("ai_mode", "DISABLED")
            if mode not in {"DISABLED", "REDACTED_EXTERNAL", "LOCAL_MODEL", "CUSTOMER_APPROVED_EXTERNAL"}:
                raise ValidationError("Invalid AI mode.")
            retention = int(request.POST.get("retention_days", "180"))
            sla = int(request.POST.get("sla_days", "7"))
            if retention not in {90, 180, 365} or not 1 <= sla <= 90:
                raise ValidationError("Choose supported retention and SLA values.")
            org.ai_mode = mode
            org.retention_days = retention
            org.critical_sla_days = sla
            address = request.POST.get("notification_email", "").strip()
            if (
                address
                and not m.OrganizationMembership.objects.filter(
                    organization=org, user__email=address, active=True
                ).exists()
            ):
                raise ValidationError("Notification address must be an active organization member.")
            org.notification_email = address
            org.full_clean()
            org.save()
            record(
                org,
                request.user,
                "organization.policy_changed",
                metadata={"ai_mode": mode, "retention_days": retention},
            )
        messages.success(request, "Security policy updated.")
        return redirect("settings_page")
    return render(
        request,
        "dashboard/settings.html",
        {
            "title": "Security policy",
            "global_policy": m.PlatformPolicy.objects.first(),
            "ai_platform_mode": settings.AI_DATA_MODE,
        },
    )


@page("compliance.read")
def compliance(request):
    if request.method == "POST":
        require(request.user, request.organization, "compliance.write")
        control = get_object_or_404(m.ComplianceControl, pk=request.POST.get("control"))
        state = request.POST.get("state")
        evidence = request.POST.get("evidence", "").strip()
        if state not in {"IMPLEMENTED", "PARTIALLY_IMPLEMENTED", "NOT_IMPLEMENTED", "NOT_APPLICABLE"}:
            raise ValidationError("Invalid readiness state.")
        if state in {"IMPLEMENTED", "NOT_APPLICABLE"} and not evidence:
            raise ValidationError("Evidence or an applicability explanation is required.")
        item, _ = m.ComplianceAssessment.objects.update_or_create(
            organization=request.organization,
            control=control,
            defaults={
                "state": state,
                "evidence": evidence,
                "assessed_by": request.user,
                "review_due": timezone.now() + timedelta(days=90),
            },
        )
        record(request.organization, request.user, "compliance.assessed", item)
        messages.success(request, "Readiness evidence saved.")
        return redirect("compliance")
    assessments = {a.control_id: a for a in m.ComplianceAssessment.objects.for_org(request.organization)}
    rows = [
        {"control": c, "assessment": assessments.get(c.pk)}
        for c in m.ComplianceControl.objects.select_related("framework").order_by("framework__name", "code")
    ]
    return render(
        request,
        "dashboard/compliance.html",
        {
            "title": "Compliance readiness",
            "controls": rows,
            "can_write": allows(request.user, request.organization, "compliance.write"),
        },
    )


@page("ai.use")
def copilot(request):
    answer = ""
    if request.method == "POST":
        finding = get_object_or_404(
            m.Finding.objects.select_related("cve"),
            organization=request.organization,
            pk=request.POST.get("finding"),
        )
        from apps.core.services.ai import explain_finding

        answer = explain_finding(
            request.organization,
            request.user,
            finding,
            request.POST.get("question", "Explain the evidence and suggest remediation."),
        )
    return render(
        request,
        "dashboard/copilot.html",
        {
            "title": "Shield AI copilot",
            "findings": m.Finding.objects.for_org(request.organization)[:200],
            "answer": answer,
            "platform_mode": settings.AI_DATA_MODE,
        },
    )


@page("event.read")
def soc(request):
    rows = m.SecurityEventReference.objects.for_org(request.organization)
    for key in ("severity", "source"):
        if request.GET.get(key):
            rows = rows.filter(**{key: request.GET[key]})
    return render(
        request,
        "dashboard/soc.html",
        {
            "title": "Security operations",
            "events": Paginator(rows, 30).get_page(request.GET.get("page")),
            "incidents": m.Incident.objects.for_org(request.organization).exclude(
                status__in=["RESOLVED", "CLOSED"]
            )[:10],
            "telemetry": m.AgentTelemetry.objects.for_org(request.organization).order_by("-created_at")[:10],
        },
    )


@page("endpoint.read")
def endpoints(request):
    return render(
        request,
        "dashboard/endpoints.html",
        {
            "title": "Endpoint security",
            "endpoints": m.Endpoint.objects.for_org(request.organization).select_related("asset"),
            "endpoint": None,
        },
    )


@page("endpoint.read")
def endpoint_detail(request, pk):
    item = get_object_or_404(m.Endpoint, organization=request.organization, pk=pk)
    if request.method == "POST":
        require(request.user, request.organization, "integration.manage")
        item.inventory = integration_service.engine_request(
            item.integration, "inventory", agent_id=item.remote_id
        )
        item.save()
        return redirect("endpoint_detail", pk=pk)
    return render(
        request,
        "dashboard/endpoint_detail.html",
        {
            "title": item.name,
            "endpoint": item,
            "inventory": json.dumps(item.inventory, indent=2),
            "events": m.SecurityEventReference.objects.for_org(request.organization).filter(asset=item.asset)[
                :30
            ]
            if item.asset_id
            else [],
            "can_sync": allows(request.user, request.organization, "integration.manage"),
        },
    )


@page("asset.read")
def web_security(request):
    return render(
        request,
        "dashboard/web_security.html",
        {
            "title": "Web & email posture",
            "monitors": m.UptimeMonitor.objects.for_org(request.organization).select_related("asset"),
            "certificates": m.CertificateMonitor.objects.for_org(request.organization).select_related(
                "asset"
            ),
            "domains": m.EmailDomainPosture.objects.for_org(request.organization).select_related("asset"),
        },
    )


@page("audit.read")
def audit(request):
    rows = m.AuditLog.objects.for_org(request.organization).select_related("actor")
    q = request.GET.get("q", "")[:100]
    if q:
        rows = rows.filter(Q(action__icontains=q) | Q(object_id__icontains=q))
    return render(
        request,
        "dashboard/audit.html",
        {"title": "Audit trail", "audit": Paginator(rows, 30).get_page(request.GET.get("page")), "q": q},
    )


@page()
def search(request):
    q = request.GET.get("q", "")[:120]
    org = request.organization
    results = []
    if q:
        for model, permission, fields, url, label in [
            (m.Asset, "asset.read", ["name", "hostname", "url", "ip"], "asset_detail", "Asset"),
            (m.Finding, "finding.read", ["title", "cve__cve_id"], "finding_detail", "Finding"),
            (m.Incident, "incident.read", ["title"], "incident_detail", "Incident"),
            (m.Endpoint, "endpoint.read", ["name", "ip"], "endpoint_detail", "Endpoint"),
            (m.EmailAnalysis, "phishing.read", ["subject", "sender_domain"], "email_detail", "Email"),
        ]:
            if not allows(request.user, org, permission):
                continue
            query = Q()
            for field in fields:
                query |= Q(**{field + "__icontains": q})
            for item in model.objects.for_org(org).filter(query)[:15]:
                results.append(
                    {
                        "label": label,
                        "title": getattr(item, "title", None)
                        or getattr(item, "name", None)
                        or getattr(item, "subject", None),
                        "url": reverse(url, args=[item.pk]),
                    }
                )
    return render(request, "dashboard/search.html", {"title": "Search", "q": q, "results": results})


@page("notification.read")
def notifications(request):
    rows = m.Notification.objects.for_org(request.organization).filter(
        Q(user__isnull=True) | Q(user=request.user)
    )
    if not allows(request.user, request.organization, "finding.read") and not allows(
        request.user, request.organization, "phishing.read"
    ):
        rows = rows.filter(user=request.user)
    if request.method == "POST":
        item = get_object_or_404(rows, pk=request.POST.get("notification"))
        item.read_at = timezone.now()
        item.save()
        return redirect("notifications")
    return render(
        request, "dashboard/notifications.html", {"title": "Notifications", "notifications": rows[:100]}
    )


@login_required
def onboarding(request):
    if not request.user.mfa_enabled:
        return redirect("mfa_setup")
    if not request.session.get("mfa_verified"):
        return redirect("mfa_verify")
    if request.method == "POST":
        name = request.POST.get("name", "").strip()
        if len(name) < 3:
            messages.error(request, "Enter an organization name.")
        else:
            with transaction.atomic():
                org = m.Organization.objects.create(
                    name=name[:160], slug=slugify(name)[:50] + "-" + secrets.token_hex(3)
                )
                m.OrganizationMembership.objects.create(organization=org, user=request.user, role="OWNER")
                record(org, request.user, "organization.created")
                request.session["organization_id"] = str(org.pk)
            messages.success(request, "Organization created. Add an asset to begin your baseline assessment.")
            return redirect("overview")
    return render(request, "dashboard/onboarding.html", {"title": "Set up your organization"})


def healthz(request):
    return JsonResponse({"status": "alive", "service": "shield-web"})


def readyz(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
        cache.set("readiness:probe", True, 10)
        if not cache.get("readiness:probe"):
            raise RuntimeError()
        return JsonResponse({"status": "ready"})
    except Exception:
        return JsonResponse({"status": "not_ready"}, status=503)


@csrf_exempt
@require_POST
def incoming_webhook(request, pk):
    if len(request.body) > 65536:
        return JsonResponse({"error": "Payload too large"}, status=413)
    hook = get_object_or_404(m.Webhook, pk=pk, enabled=True, direction="INBOUND")
    from apps.accounts.security import throttle

    if not throttle("webhook:" + str(pk), 120, 60):
        return JsonResponse({"error": "Rate limit exceeded"}, status=429)
    from apps.core.services.webhooks import receive

    try:
        item = receive(hook, request.headers, request.body, json.loads(request.body))
        return JsonResponse({"accepted": str(item.pk)}, status=202)
    except (ValidationError, ValueError):
        return JsonResponse(
            {"error": "Invalid, expired, replayed, or unsupported webhook payload"}, status=400
        )


def error_page(request, exception=None, status=500):
    return render(request, "error.html", {"status": status}, status=status)
