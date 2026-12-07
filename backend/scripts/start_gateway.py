import os
import sys
from pathlib import Path
from dotenv import load_dotenv

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
load_dotenv(root.parent / ".env")
os.environ.setdefault("GATEWAY_BIND", "127.0.0.1")
os.environ.setdefault("GATEWAY_STATE_DIR", str(root.parent / "database" / "gateway_state"))
from integrations.gateway_server import main  # noqa: E402

main()
