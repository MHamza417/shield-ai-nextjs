"""Searchable, tenant-scoped choices for large forms; never enumerate full tenants."""
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import JsonResponse
from apps.accounts.permissions import allows
from apps.accounts.models import User
from apps.core import models as m


@login_required
def options(request):
    org = request.organization
    if not org or not request.user.mfa_enabled or not request.session.get('mfa_verified'):
        raise PermissionDenied()
    kind = request.GET.get('kind')
    choices = {
        'scan_assets': (m.Asset.objects.for_org(org).filter(state='SCAN_AUTHORIZED'), ['name','hostname'], ['scan.run','schedule.manage']),
        'email_domains': (m.Asset.objects.for_org(org).filter(asset_type='EMAIL_DOMAIN',state__in=['VERIFIED','SCAN_AUTHORIZED']), ['name','hostname'], ['awareness.manage']),
        'members': (User.objects.filter(memberships__organization=org,memberships__active=True).distinct(), ['email','first_name'], ['finding.write','awareness.manage']),
        'findings': (m.Finding.objects.for_org(org), ['title'], ['ai.use']),
        'verification_scans': (m.ScanJob.objects.for_org(org).filter(state='COMPLETED'), [], ['finding.write']),
    }
    if kind not in choices:
        return JsonResponse({'error':'Unknown choice resource'},status=400)
    qs, fields, permissions = choices[kind]
    if not any(allows(request.user, org, permission) for permission in permissions):
        raise PermissionDenied()
    if kind == 'verification_scans':
        from django.shortcuts import get_object_or_404
        from uuid import UUID
        try:
            finding_id = UUID(request.GET.get('finding', ''))
        except ValueError:
            return JsonResponse({'error':'Invalid finding'},status=400)
        finding=get_object_or_404(m.Finding,pk=finding_id,organization=org)
        qs=qs.filter(asset=finding.asset,started_at__gt=finding.last_seen).select_related('profile')
    q=request.GET.get('q','')[:120]
    if q and fields:
        expr=Q()
        for field in fields:
            expr |= Q(**{field+'__icontains':q})
        qs=qs.filter(expr)
    page=Paginator(qs.order_by('pk'),30).get_page(request.GET.get('page'))
    response=JsonResponse({'options':[{'value':str(row.pk),'label':(row.email if kind=='members' else row.title if kind=='findings' else str(row.profile.name)+' · '+str(row.finished_at) if kind=='verification_scans' else row.name)} for row in page], 'page':page.number,'pages':page.paginator.num_pages,'total':page.paginator.count})
    response['Cache-Control']='no-store, private'
    return response
