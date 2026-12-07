"""Explicit JSON presentation boundary consumed by the Next.js application.

Never serialize model.__dict__, arbitrary fields, secrets, or HTML. Unknown
model types fail closed. Lists are bounded and individually paginated.
"""
from datetime import date, datetime
from decimal import Decimal
from uuid import UUID
from django import forms
from django.contrib.messages import get_messages
from django.core.paginator import Page, Paginator
from django.db.models import Model, QuerySet, Manager
from django.http import JsonResponse
from django.middleware.csrf import get_token
from django.utils.html import strip_tags
from django.utils.functional import Promise
from .context import shell

FIELDS = {
    'User': 'email first_name last_name mfa_enabled',
    'Organization': 'name slug plan scan_paused ai_mode retention_days critical_sla_days notification_email is_demo',
    'OrganizationMembership': 'organization user role active',
    'PlatformPolicy': 'scan_paused',
    'Asset': 'name asset_type hostname url ip network_range environment criticality internet_facing state verification_token business_owner technical_owner tags notes last_seen last_scan',
    'AssetVerification': 'asset method successful evidence verified_by',
    'AssetAuthorization': 'approved_by method evidence scope approved_profiles enhanced expires_at revoked_at',
    'Integration': 'kind name endpoint enabled approved health last_checked last_error events_synced_until',
    'Endpoint': 'asset name os ip status agent_version last_heartbeat inventory',
    'ScanProfile': 'slug name engine description max_rps max_concurrency timeout_seconds max_requests production_allowed authentication_allowed intrusiveness enabled',
    'ScanJob': 'asset profile requested_by state progress confirmed started_at finished_at error cancel_requested summary',
    'ScanSchedule': 'asset profile owner interval_hours next_run enabled',
    'Finding': 'asset title description source cve cwe component location cvss epss kev risk_score risk_explanation severity status evidence evidence_hash recommendation references assigned_to sla_deadline first_seen last_seen detections is_demo',
    'FindingHistory': 'actor old_status new_status note',
    'RiskAcceptance': 'reason controls owner approver expires_at expired',
    'RemediationTask': 'owner department plan evidence ticket due_at completed_at',
    'CVERecord': 'cve_id description cvss vector cwe epss kev published modified references vendor_product',
    'Incident': 'title severity status owner detected_at acknowledged_at resolved_at containment_notes root_cause remediation lessons_learned',
    'IncidentTimeline': 'actor note state',
    'EmailAnalysis': 'subject sender sender_domain state classification risk analysis sha256 analyst_verdict analyst_notes reviewed_by',
    'EmailIndicator': 'kind value signals',
    'QuarantinedAttachment': 'filename mime size sha256 verdict engine_result unsafe',
    'PhishingCampaign': 'name email_domain owner approver state launched_at',
    'PhishingCampaignRecipient': 'user organization delivery_state sent_at clicked_at completed_at reported_at suppressed',
    'SecurityEventReference': 'asset timestamp source category severity rule title description user process source_ip destination_ip mitre raw_reference',
    'AgentTelemetry': 'agent_id tool action target_service records_accessed success risk signals',
    'FeedState': 'name last_success last_error records',
    'AuditLog': 'actor action object_type object_id ip metadata',
    'Notification': 'title body severity read_at',
    'Report': 'title kind generated_by sha256',
    'SecurityScoreSnapshot': 'score coverage explanation',
    'ComplianceFramework': 'name version source description',
    'ComplianceControl': 'framework code title guidance',
    'ComplianceAssessment': 'state evidence assessed_by review_due',
    'UptimeMonitor': 'asset interval_minutes enabled last_checked last_up',
    'CertificateMonitor': 'asset issuer expires_at fingerprint valid',
    'EmailDomainPosture': 'asset spf dmarc mx dkim_selector dkim notes',
    'DeviceSession': 'ip user_agent created_at revoked_at',
    'LoginRecord': 'ip user_agent success created_at',
    'APIToken': 'label created_at expires_at revoked_at',
}
LINKS = {'Asset': 'assets', 'Finding': 'findings', 'Incident': 'incidents',
         'Endpoint': 'endpoints', 'EmailAnalysis': 'phishing/email', 'PhishingCampaign': 'phishing/campaigns'}


def form_schema(form):
    fields = []
    for name, field in form.fields.items():
        widget = field.widget
        sensitive = isinstance(widget, forms.PasswordInput) or name in {'credentials', 'config'}
        value = None if sensitive else form[name].value()
        item = {'name': name, 'label': str(field.label or name.replace('_', ' ').title()),
                'required': field.required, 'help': strip_tags(str(field.help_text)),
                'errors': [str(x) for x in form.errors.get(name, [])],
                'value': value, 'type': getattr(widget, 'input_type', 'text'),
                'maxLength': getattr(field, 'max_length', None)}
        if isinstance(widget, forms.Textarea):
            item['type'] = 'textarea'
        if isinstance(widget, forms.Select):
            item['type'] = 'select'
            item['multiple'] = isinstance(widget, forms.SelectMultiple)
            lookup = {'asset':'scan_assets','email_domain':'email_domains','recipients':'members'}.get(name)
            if lookup and isinstance(field, forms.ModelChoiceField):
                item['optionsUrl'] = '/api/ui/options/?kind=' + lookup
                item['options'] = []
            else:
                item['options'] = [{'value': str(v), 'label': str(label)} for v, label in widget.choices]
        if isinstance(widget, forms.FileInput):
            item['accept'] = widget.attrs.get('accept', '')
        fields.append(item)
    return {'fields': fields, 'errors': [str(x) for x in form.non_field_errors()]}


def encode(value, depth=0):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (date, datetime, Decimal, UUID, Promise)):
        return str(value)
    if isinstance(value, forms.BaseForm):
        return form_schema(value)
    if isinstance(value, Model):
        name = value._meta.object_name
        if name not in FIELDS:
            raise TypeError(f'No public presentation schema for {name}')
        out = {'id': str(value.pk), '_type': name}
        if name in LINKS:
            out['href'] = f'/{LINKS[name]}/{value.pk}/'
        selected = FIELDS[name].split() if depth < 2 else [f for f in ['name', 'title', 'email', 'cve_id', 'code'] if f in FIELDS[name].split()]
        for field in selected:
            out[field] = encode(getattr(value, field), depth + 1)
        if hasattr(value, 'created_at'):
            out['created_at'] = str(value.created_at)
        return out
    if isinstance(value, Page):
        return {'items': [encode(x) for x in value], 'page': value.number,
                'pages': value.paginator.num_pages, 'total': value.paginator.count, 'pageParam': 'page'}
    if isinstance(value, (QuerySet, Manager)):
        return [encode(x, depth) for x in value.all()[:100]]
    if isinstance(value, dict):
        return {str(k): encode(v, depth) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [encode(x, depth) for x in value]
    raise TypeError(f'Unsupported presentation value: {type(value).__name__}')


def render(request, template, context=None, status=200, **kwargs):
    context = dict(context or {})
    screen = template.rsplit('/', 1)[-1].replace('.html', '')
    if screen == 'email_detail':
        context['attachments'] = context['email'].attachments.all()
        context['indicators'] = context['email'].indicators.all()
    # Lookup choices use a separate searchable endpoint; omit full model/evidence lists.
    if screen == 'finding_detail':
        context.pop('members', None)
        context.pop('verification_scans', None)
    if screen == 'copilot':
        context.pop('findings', None)
    pagination = {}
    for key, value in list(context.items()):
        if isinstance(value, (QuerySet, Manager)):
            qs = value.all()
            if not qs.ordered:
                qs = qs.order_by('pk')
            paginator = Paginator(qs, 30)
            param = f'{key}_page'
            page = paginator.get_page(request.GET.get(param, 1))
            context[key] = page
            pagination[key] = param
    encoded = encode(context)
    for key, param in pagination.items():
        encoded[key]['pageParam'] = param
    verified = request.user.is_authenticated and request.user.mfa_enabled and request.session.get('mfa_verified')
    shell_data = encode(shell(request)) if verified else {}
    payload = {'app': 'DPO Shield AI', 'screen': screen, 'title': context.get('title', 'Secure access'),
               'data': encoded, 'shell': shell_data,
               'user': encode(request.user) if verified else None, 'csrfToken': get_token(request),
               'messages': [{'level': m.tags, 'text': str(m)} for m in get_messages(request)]}
    response = JsonResponse(payload, status=status)
    response['Cache-Control'] = 'no-store, private'
    return response


def csrf_failure(request, reason=''):
    return JsonResponse({'error': 'Security token expired or origin rejected. Refresh the page and try again.'}, status=403)
