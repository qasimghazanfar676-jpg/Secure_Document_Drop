"""Run the deliberately insecure demo copy of Secure Document Drop.

LOCAL TESTING ONLY. This copy is used to show attacks before and after the fixes.
It always binds to 127.0.0.1 on port 5001, uses its own database, upload folder and
keys (separate from the real application) and must never be exposed or deployed.

    python vulnerable_app\\run_vulnerable.py
"""

import os
import secrets
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))      # use this folder's modules, not the project root's
os.chdir(HERE)

HOST = "127.0.0.1"                 # fixed on purpose: never listen on other interfaces
PORT = 5001

env_file = HERE / ".env"           # git-ignored; created on first run with random keys
if not env_file.exists():
    env_file.write_text(
        f"SECRET_KEY={secrets.token_hex(32)}\nDOC_KEY={secrets.token_hex(32)}\n",
        encoding="utf-8",
    )

from dotenv import load_dotenv     # noqa: E402

load_dotenv(env_file)
os.environ.setdefault("DATABASE_PATH", str(HERE / "instance" / "vulnerable.db"))
os.environ.setdefault("UPLOAD_DIR", str(HERE / "uploads"))

import app as vulnerable_module    # noqa: E402
from db import init_db             # noqa: E402

flask_app = vulnerable_module.app
db_file = Path(flask_app.config["DATABASE_PATH"])
if not db_file.exists():
    with flask_app.app_context():
        init_db()

print("=" * 66)
print(" VULNERABLE DEMO COPY - local testing only - http://127.0.0.1:%d" % PORT)
print(" Use synthetic data only. Never expose this server to a network.")
print("=" * 66)
flask_app.run(host=HOST, port=PORT, debug=False)
