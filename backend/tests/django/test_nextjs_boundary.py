import json
import pytest
from django.test import Client
from apps.accounts.models import APIToken, DeviceSession
from apps.core import models as m
from apps.core.crypto import encrypt
from django.utils import timezone
from datetime import timedelta

pytestmark = pytest.mark.django_db


def test_json_contract_never_discloses_credentials(authed, estate):
    m.Integration.objects.create(organization=estate['org'], name='Sensitive integration', kind='ZAP',
        ciphertext=encrypt({'api_key':'never-show-this-key'}), config={'secret':'private-config'})
    APIToken.objects.create(user=estate['user'], organization=estate['org'], digest='token-digest-must-stay-private',
        expires_at=timezone.now()+timedelta(hours=1))
    DeviceSession.objects.create(user=estate['user'],session_key='session-secret-must-stay-private')
    for route in ['/','/integrations/','/team/','/accounts/sessions/','/settings/']:
        response=authed.get(route)
        assert response.status_code == 200
        payload=response.json()
        assert payload['app']=='DPO Shield AI'
        assert payload['csrfToken']
        assert response['Cache-Control']=='no-store, private'
        encoded=json.dumps(payload)
        for secret in ['never-show-this-key','private-config','token-digest-must-stay-private',
                       'session-secret-must-stay-private','totp_ciphertext','recovery_hashes','session_key','digest']:
            assert secret not in encoded
        assert estate['user'].password not in encoded


def test_pre_mfa_response_does_not_contain_tenant_data(client,estate):
    client.force_login(estate['user'])
    response=client.get('/accounts/mfa/')
    assert response.json()['shell']=={}
    assert response.json()['user'] is None
    assert estate['org'].name not in response.content.decode()


def test_browser_redirect_contract(estate):
    client=Client(HTTP_X_SHIELD_UI='1')
    response=client.get('/assets/')
    assert response.status_code==200
    assert response.json()['redirect'].startswith('/accounts/login/')
    assert 'no-store' in response['Cache-Control']


def test_untrusted_origin_rejected_even_with_valid_csrf(estate):
    client=Client(enforce_csrf_checks=True)
    token=client.get('/accounts/login/').json()['csrfToken']
    assert client.post('/accounts/login/',{'email':estate['user'].email,'password':'Unique-test-password-2026!'},
        HTTP_X_CSRFTOKEN=token,HTTP_ORIGIN='https://evil.example').status_code==403


def test_valid_csrf_login_preserves_cookie_rotation(estate):
    client=Client(enforce_csrf_checks=True,HTTP_X_SHIELD_UI='1')
    token=client.get('/accounts/login/').json()['csrfToken']
    response=client.post('/accounts/login/',{'email':estate['user'].email,'password':'Unique-test-password-2026!'},
        HTTP_X_CSRFTOKEN=token,HTTP_ORIGIN='http://localhost:3000')
    assert response.json()['redirect']=='/accounts/mfa/'
    assert response.cookies['sessionid']['httponly']
    assert client.get('/assets/').json()['redirect'].startswith('/accounts/login/')


def test_password_change_requires_second_factor(client,estate):
    client.force_login(estate['user'])
    assert client.get('/accounts/password/change/').url=='/accounts/mfa/'


def test_browser_read_and_write_budgets(authed):
    for _ in range(60):
        assert authed.post('/notifications/',{'notification':'not-a-uuid'}).status_code in {302,400}
    response=authed.post('/notifications/',{})
    assert response.status_code==429
    assert response['Retry-After']=='60'


def test_password_reset_rate_limited_without_account_disclosure(client):
    for _ in range(5):
        assert client.post('/accounts/password/reset/', {'email':'unknown@example.com'}).status_code==302
    assert client.post('/accounts/password/reset/', {'email':'unknown@example.com'}).status_code==429


def test_new_lists_are_paginated_with_stable_order(authed,estate):
    m.Incident.objects.bulk_create([m.Incident(organization=estate['org'],title=f'Incident {n}') for n in range(35)])
    page1=authed.get('/incidents/').json()['data']['incidents']
    page2=authed.get('/incidents/?incidents_page=2').json()['data']['incidents']
    assert page1['total']==35 and len(page1['items'])==30 and len(page2['items'])==5
    assert not ({r['id'] for r in page1['items']} & {r['id'] for r in page2['items']})


def test_sql_like_search_is_treated_as_literal(authed,estate):
    response=authed.get('/assets/', {'q': "' OR 1=1; DROP TABLE core_asset; --"})
    assert response.status_code==200 and response.json()['data']['assets']['total']==0
    assert m.Asset.objects.filter(pk=estate['asset'].pk).exists()


def test_revoked_membership_cannot_read_browser_or_api(authed,estate):
    m.OrganizationMembership.objects.filter(user=estate['user']).update(active=False)
    assert authed.get('/assets/').url=='/onboarding/'
    assert authed.get('/api/v1/assets/').status_code==403


def test_forwarded_address_is_ignored_from_untrusted_peer(client,settings):
    settings.TRUSTED_PROXY_CIDRS=['172.29.81.10/32']
    for _ in range(5):
        client.post('/accounts/login/',{'email':'no@example.com','password':'bad'},HTTP_X_REAL_IP='198.51.100.1')
    response=client.post('/accounts/login/',{'email':'no@example.com','password':'bad'},HTTP_X_REAL_IP='198.51.100.2')
    assert response.status_code==429


def test_response_security_headers_on_json(authed):
    response=authed.get('/team/')
    assert response['X-Content-Type-Options']=='nosniff'
    assert response['X-Frame-Options']=='DENY'
    assert 'object-src' in response['Content-Security-Policy']


def test_searchable_choices_are_tenant_scoped(authed,estate):
    response=authed.get('/options/',{'kind':'scan_assets'})
    values=[r['value'] for r in response.json()['options']]
    assert str(estate['asset'].pk) in values
    assert str(estate['foreign'].pk) not in values


def test_searchable_choices_paginate_without_leaking_user_secrets(authed,estate):
    from apps.accounts.models import User
    for i in range(34):
        user=User.objects.create_user(f'member{i}@example.com',None)
        m.OrganizationMembership.objects.create(organization=estate['org'],user=user,role='SOC_ANALYST')
    response=authed.get('/options/',{'kind':'members'})
    assert len(response.json()['options'])==30 and response.json()['total']==35
    assert len(authed.get('/options/',{'kind':'members','page':2}).json()['options'])==5
    assert authed.get('/options/',{'kind':'members','q':'member19@'}).json()['total']==1
    assert 'password' not in response.content.decode()


def test_auditor_cannot_use_mutation_choice_endpoints(authed,estate):
    m.OrganizationMembership.objects.filter(user=estate['user']).update(role='AUDITOR')
    for kind in ['scan_assets','email_domains','members','findings','verification_scans']:
        assert authed.get('/options/',{'kind':kind}).status_code==403
