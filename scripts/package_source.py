"""Create the clean source ZIP; exclude secrets, state, binaries and generated caches."""
from pathlib import Path
import argparse
import zipfile

ROOT=Path(__file__).resolve().parents[1]
EXCLUDED={'.venv','node_modules','.next','__pycache__','.pytest_cache','.ruff_cache','.git','.vendor','private_media','run','gateway_state','test-results','playwright-report','staticfiles'}
parser=argparse.ArgumentParser()
parser.add_argument('output',nargs='?',default=str(ROOT.parent/'DPO_Shield_AI_NextJS_Updated.zip'))
args=parser.parse_args()
with zipfile.ZipFile(args.output,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as archive:
    for path in sorted(ROOT.rglob('*')):
        if not path.is_file():continue
        relative=path.relative_to(ROOT)
        if any(part in EXCLUDED for part in relative.parts):continue
        if path.name.startswith('.env') and path.name!='.env.example':continue
        if path.suffix in {'.pyc','.sqlite3','.log','.tsbuildinfo','.png'}:continue
        if path.name in {'.coverage','npm-lock-update.txt','npm-install.txt'} or '-initial.' in path.name:continue
        archive.write(path,Path('ShieldAI_NextJS')/relative)
print(args.output)
