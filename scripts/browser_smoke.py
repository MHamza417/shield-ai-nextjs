"""Real Chromium E2E against an isolated local database; no public targets or email sends.
Install backend requirements/dev.txt and `python -m playwright install chromium` first.
Use --chromium-path for an already installed Chromium executable.
"""
import argparse
import base64
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request
import pyotp
from playwright.sync_api import sync_playwright, expect

ROOT=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser()
parser.add_argument('--chromium-path')
parser.add_argument('--port',type=int,default=3300)
parser.add_argument('--api-port',type=int,default=8300)
args=parser.parse_args()
origin=f'http://localhost:{args.port}'
results={'checks':[], 'console_errors':[], 'network_failures':[]}

def check(name):
    results['checks'].append(name)
    print('PASS',name,flush=True)

def wait_ready(url):
    for _ in range(100):
        try:
            with urllib.request.urlopen(url,timeout=2) as r:
                if r.status==200:return
        except Exception:
            time.sleep(.2)
    raise RuntimeError('Local service did not start: '+url)

with tempfile.TemporaryDirectory(prefix='shield-e2e-') as temp, ExitStack() as stack:
    folder=Path(temp)
    env=dict(os.environ, SECRET_KEY=secrets.token_urlsafe(64), INTEGRATION_ENCRYPTION_KEY=base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),GATEWAY_SIGNING_KEY=secrets.token_urlsafe(48),
        DB_ENGINE='sqlite',SQLITE_PATH=str(folder/'test.sqlite3'),LOCAL_EAGER='1',ALLOW_DEMO_SEED='True',DEMO_PASSWORD=secrets.token_urlsafe(20),
        DJANGO_SETTINGS_MODULE='config.settings.development',PRIVATE_MEDIA_ROOT=str(folder/'private'),APP_BASE_URL=origin,CSRF_TRUSTED_ORIGINS=origin,ALLOWED_HOSTS='localhost,127.0.0.1',NEXT_TELEMETRY_DISABLED='1',BACKEND_URL=f'http://127.0.0.1:{args.api_port}', PORT=str(args.port))
    logs=stack.enter_context((ROOT.parent/'e2e-server.log').open('w'))
    subprocess.run([sys.executable,'scripts/container_bootstrap.py'],cwd=ROOT/'backend',env=env,stdout=logs,stderr=logs,check=True)
    commands=[([sys.executable,'manage.py','runserver',f'127.0.0.1:{args.api_port}','--noreload'],ROOT/'backend'),(['node','scripts/start.mjs'],ROOT/'frontend')]
    processes=[]
    for cmd,cwd in commands:
        process=subprocess.Popen(cmd,cwd=cwd,env=env,stdout=logs,stderr=logs);processes.append(process)
        stack.callback(process.kill)
    wait_ready(f'http://127.0.0.1:{args.api_port}/healthz')
    wait_ready(origin+'/accounts/login/')
    with sync_playwright() as pw:
        browser=pw.chromium.launch(headless=True,executable_path=args.chromium_path,args=['--no-sandbox','--disable-dev-shm-usage'])
        context=browser.new_context(viewport={'width':1440,'height':1000})
        page=context.new_page()
        page.on('pageerror',lambda e:results['console_errors'].append(str(e)))
        page.goto(origin+'/accounts/login/')
        expect(page.get_by_role('heading',name='Welcome back.')).to_be_visible()
        page.screenshot(path=str(ROOT.parent/'login-preview.png'),full_page=True)
        page.get_by_label('Work email').fill('admin@shield.test')
        page.get_by_label('Password',exact=False).fill(env['DEMO_PASSWORD'])
        page.get_by_role('button',name='Continue securely').click()
        expect(page.get_by_role('heading',name='Protect your account.')).to_be_visible()
        secret=page.get_by_test_id('totp-secret').inner_text().strip()
        page.get_by_label('Authentication code').fill(pyotp.TOTP(secret).now())
        page.get_by_role('button',name='Verify and continue').click()
        expect(page.get_by_role('heading',name='Save your recovery codes.')).to_be_visible()
        codes=page.locator('.recovery-codes code').all_text_contents()
        assert len(codes)==8
        page.get_by_role('link',name='I’ve saved my codes — continue').click()
        expect(page.get_by_role('heading',name='Security overview',exact=True)).to_be_visible()
        check('Password login, first-use MFA enrollment, one-time recovery codes, dashboard')
        page.screenshot(path=str(ROOT.parent/'dashboard-preview.png'),full_page=True)
        paths=['assets','findings','soc','endpoints','web-security','phishing','scans','incidents','compliance','reports','copilot','integrations','team','settings','audit','search','notifications','accounts/sessions','accounts/password/change','onboarding']
        for path in paths:
            page.goto(origin+'/'+path+'/')
            expect(page.locator('h1')).to_be_visible()
            expect(page.get_by_text('Loading your workspace…')).to_have_count(0)
            assert page.get_by_text('Page unavailable',exact=True).count()==0, path
            assert not page.locator('.flash.error').count(),(path,page.locator('.flash.error').all_text_contents())
        check('All 20 workspace/account routes render without runtime errors')
        page.goto(origin+'/scans/new/')
        expect(page.locator('select[name="asset"] option')).not_to_have_count(1)
        page.locator('select[name="asset"]').select_option(index=1)
        expect(page.locator('select[name="profile"]')).to_be_visible()
        page.goto(origin+'/findings/')
        page.locator('tbody a').first.click()
        expect(page.locator('select[name="owner"] option')).not_to_have_count(1)
        page.locator('select[name="owner"]').select_option(label='admin@shield.test')
        page.locator('[name="plan"]').fill('Local remediation plan')
        page.get_by_role('button',name='Assign owner').click()
        expect(page.get_by_text('Local remediation plan',exact=True)).to_be_visible()
        page.goto(origin+'/phishing/campaigns/new/')
        expect(page.locator('select[name="recipients"] option')).not_to_have_count(0)
        page.locator('[name="name"]').fill('Local awareness draft')
        page.locator('select[name="email_domain"]').select_option(index=1)
        page.locator('select[name="recipients"]').select_option(label='admin@shield.test')
        page.get_by_role('button',name='Submit',exact=True).click()
        expect(page.get_by_role('heading',name='Local awareness draft',exact=True)).to_be_visible()
        check('Searchable form choices, finding assignment and unsent awareness draft')
        page.goto(origin+'/assets/new/')
        expect(page.get_by_role('button',name='Submit',exact=True)).to_be_visible()
        page.get_by_label('Name',exact=False).first.fill('Browser E2E asset')
        page.locator('[name="url"]').fill('https://owned.example')
        page.locator('[name="notes"]').fill('<img src=x onerror="window.__xss=1">')
        page.get_by_role('button',name='Submit',exact=True).click()
        expect(page.get_by_role('heading',name='Browser E2E asset',exact=True)).to_be_visible()
        assert page.evaluate('window.__xss') is None
        expect(page.get_by_text('<img src=x onerror="window.__xss=1">',exact=True)).to_be_visible()
        assert not page.locator('.flash.error').count()
        check('Asset creation with CSRF and stored XSS payload rendered as inert text')
        page.goto(origin+'/incidents/new/')
        page.locator('[name="title"]').fill('Browser investigation')
        page.get_by_role('button',name='Submit',exact=True).click()
        expect(page.get_by_role('heading',name='Browser investigation',exact=True)).to_be_visible()
        page.locator('[name="note"]').fill('Browser evidence review')
        page.locator('[name="status"]').select_option('INVESTIGATING')
        page.get_by_role('button',name='Update timeline').click()
        expect(page.get_by_text('Browser evidence review',exact=True)).to_be_visible()
        check('Incident creation and evidence timeline update')
        page.goto(origin+'/report-phishing/')
        page.locator('input[type=file]').set_input_files(str(ROOT/'backend/fixtures/benign-training.eml'))
        page.get_by_role('button',name='Submit',exact=True).click()
        expect(page.get_by_role('heading',name='Message evidence',exact=True)).to_be_visible()
        page.locator('[name="verdict"]').select_option('BENIGN')
        page.locator('[name="notes"]').fill('Reviewed in local browser test')
        page.get_by_role('button',name='Save verdict').click()
        expect(page.locator('dd').filter(has_text='Reviewed in local browser test')).to_be_visible()
        check('Private .eml upload, static analysis and analyst verdict')
        page.goto(origin+'/reports/')
        page.get_by_role('button',name='Generate report').click()
        expect(page.get_by_text('Report snapshot generated.',exact=True)).to_be_visible()
        with page.expect_download() as download:
            page.get_by_role('link',name='PDF ↓',exact=True).first.click()
        result=download.value
        assert Path(result.path()).read_bytes().startswith(b'%PDF-')
        check('Authenticated report generation and PDF download')
        page.goto(origin+'/')
        page.set_viewport_size({'width':390,'height':844})
        expect(page.get_by_role('heading',name='Security overview',exact=True)).to_be_visible()
        page.get_by_role('button',name='Toggle navigation').click()
        expect(page.locator('aside nav')).to_be_visible()
        page.get_by_role('link',name='Asset inventory',exact=True).click()
        expect(page.get_by_role('heading',name='Asset inventory',exact=True).first).to_be_visible()
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth+1')
        page.screenshot(path=str(ROOT.parent/'mobile-preview.png'),full_page=True)
        check('390px mobile navigation and horizontal overflow')
        page.get_by_role('button',name='Sign out').click()
        expect(page.get_by_role('heading',name='Welcome back.')).to_be_visible()
        page.get_by_label('Work email').fill('admin@shield.test');page.get_by_label('Password',exact=False).fill(env['DEMO_PASSWORD'])
        page.get_by_role('button',name='Continue securely').click()
        expect(page.get_by_role('heading',name='Verify it’s you.')).to_be_visible()
        page.get_by_label('Authentication code').fill(codes[0]);page.get_by_role('button',name='Verify and continue').click()
        expect(page.get_by_role('heading',name='Security overview',exact=True)).to_be_visible()
        check('Logout and returning sign-in with a recovery code')
        # A modest authenticated smoke load, not a production-capacity claim.
        import concurrent.futures
        import httpx
        import statistics
        cookies={c['name']:c['value'] for c in context.cookies()}
        def read_record(i):
            begin=time.perf_counter()
            with httpx.Client(cookies=cookies,trust_env=False,timeout=30) as client:
                response=client.get(origin+'/api/ui/assets/')
            return response.status_code,(time.perf_counter()-begin)*1000
        begin=time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            timings=list(pool.map(read_record,range(100)))
        elapsed=time.perf_counter()-begin
        assert all(status==200 for status,_ in timings),dict((status,sum(s==status for s,_ in timings)) for status,_ in timings)
        latency=sorted(t for _,t in timings)
        results['load_smoke']={'requests':100,'concurrency':10,'errors':0,'elapsed_seconds':round(elapsed,2),'requests_per_second':round(100/elapsed,2),'median_ms':round(statistics.median(latency),2),'p95_ms':round(latency[94],2),'environment':'Next.js production build + Django development server + SQLite; not a production benchmark'}
        check('100 authenticated reads at 10 concurrent clients')
        assert not results['console_errors'],results['console_errors']
        check('No uncaught browser JavaScript errors')
        browser.close()
    (ROOT/'artifacts/browser-results.json').write_text(json.dumps(results,indent=2))
    print('Browser validation complete.',flush=True)
