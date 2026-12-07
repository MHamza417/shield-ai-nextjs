#!/usr/bin/env python3
"""Cross-platform localhost setup/start. Uses checked-in locks; never disables TLS checks."""
import argparse
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / 'backend'
FRONTEND = ROOT / 'frontend'
VENV = ROOT / '.venv'
PYTHON = VENV / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
NPM = shutil.which('npm.cmd' if os.name == 'nt' else 'npm')


def run(args, cwd=ROOT):
    subprocess.run([str(x) for x in args], cwd=cwd, check=True)


def setup():
    if not (3, 12) <= sys.version_info[:2] < (3, 15):
        raise SystemExit('Install Python 3.12, 3.13 or 3.14, then run setup again.')
    if not NPM:
        raise SystemExit('Install Node.js 22 or 24 LTS, reopen the terminal, then run setup again.')
    run([sys.executable, '-m', 'venv', VENV])
    run([PYTHON, '-m', 'pip', 'install', '-r', BACKEND / ('requirements/runtime-lock-py314.txt' if sys.version_info >= (3,14) else 'requirements/runtime-lock.txt')])
    run([PYTHON, BACKEND/'scripts/init_env.py', '--native'])
    run([PYTHON, BACKEND/'scripts/container_bootstrap.py'])
    run([NPM, 'ci', '--no-fund'], FRONTEND)
    run([NPM, 'run', 'build'], FRONTEND)
    print('\nSetup complete. Run start_local.cmd (Windows) or python scripts/local.py start.')
    print('Open http://localhost:3000. Demo email: admin@shield.test')
    print('Your unique password is DEMO_PASSWORD in .env. MFA enrollment is required.')


def start():
    if not PYTHON.exists() or not (FRONTEND/'.next/BUILD_ID').exists():
        raise SystemExit('Run setup_local.cmd or python scripts/local.py setup first.')
    children = []
    def stop(*_, exit_code=0):
        for child in children:
            if child.poll() is None:
                child.terminate()
        for child in children:
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
        raise SystemExit(exit_code)
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    env = dict(os.environ, NEXT_TELEMETRY_DISABLED='1')
    children.append(subprocess.Popen([str(PYTHON), 'manage.py', 'runserver', '127.0.0.1:8000', '--noreload'],cwd=BACKEND,env=env))
    children.append(subprocess.Popen([str(PYTHON), 'scripts/start_gateway.py'],cwd=BACKEND,env=env))
    children.append(subprocess.Popen([shutil.which('node'), 'scripts/start.mjs'],cwd=FRONTEND,env=env))
    print('\nOpen http://localhost:3000. Press Ctrl+C here to stop all services.\n',flush=True)
    while True:
        if any(c.poll() is not None for c in children):
            print('A service stopped. Check the error above. Stopping the remaining services.',flush=True)
            stop(exit_code=1)
        time.sleep(1)


if __name__ == '__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('command',choices=['setup','start'])
    command=parser.parse_args().command
    try:
        setup() if command=='setup' else start()
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f'Setup stopped because a command failed (exit {exc.returncode}). Review the error above.') from exc
