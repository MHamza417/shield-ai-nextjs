"""Validate source/configuration without deploying or contacting scanners."""
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import yaml

ROOT=Path(__file__).resolve().parents[1]
ARTIFACTS=ROOT/'artifacts'
ARTIFACTS.mkdir(exist_ok=True)


def run(name,command,env=None,cwd=None):
    result=subprocess.run(command,cwd=cwd or ROOT/'backend',env=env,capture_output=True,text=True)
    (ARTIFACTS/name).write_text(result.stdout+result.stderr)
    if result.returncode:raise SystemExit(f'Check failed: {name}')


env=dict(os.environ,SECRET_KEY=secrets.token_urlsafe(64),INTEGRATION_ENCRYPTION_KEY=base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),GATEWAY_SIGNING_KEY=secrets.token_urlsafe(48),DJANGO_SETTINGS_MODULE='config.settings.production',ALLOW_DEMO_SEED='False',LOCAL_EAGER='0',DB_ENGINE='mysql',DB_PASSWORD=secrets.token_urlsafe(24),GATEWAY_URL='https://gateway.example.com',APP_BASE_URL='https://security.example.com',ALLOWED_HOSTS='security.example.com',CSRF_TRUSTED_ORIGINS='https://security.example.com')
run('production-check.txt',[sys.executable,'manage.py','check','--deploy','--fail-level','WARNING'],env)
run('migration-check.txt',[sys.executable,'manage.py','makemigrations','--check','--dry-run'])
run('django-check.txt',[sys.executable,'manage.py','check'])
run('openapi-check.txt',[sys.executable,'manage.py','spectacular','--file','../docs/openapi.yaml','--validate','--fail-on-warn'])
# The example environment must fail closed in production, rather than start insecurely.
bad=dict(env,ALLOW_DEMO_SEED='True')
result=subprocess.run([sys.executable,'manage.py','check'],cwd=ROOT/'backend',env=bad,capture_output=True,text=True)
assert result.returncode and 'forbids demo' in result.stderr
checks=[]
for name in ['compose.yml','compose.security.yml','compose.production.yml']:
    class Loader(yaml.SafeLoader):
        pass
    Loader.add_constructor('!override',lambda loader,node:loader.construct_sequence(node))
    data=yaml.load((ROOT/name).read_text(),Loader=Loader)
    assert isinstance(data.get('services'),dict)
    for service in data['services'].values():
        for mount in service.get('tmpfs', []):
            assert isinstance(mount, str) and mount.startswith('/'), f'{name}: invalid tmpfs mount {mount}'
    checks.append({'file':name,'yaml_parse':'passed','services':list(data['services'])})
(ARTIFACTS/'config-syntax.json').write_text(json.dumps({'checks':checks,'note':'YAML parsing only. Docker Compose runtime and Nginx execution were not available.'},indent=2))
print('Django, production fail-closed configuration, migrations, OpenAPI and YAML syntax checks passed.')
