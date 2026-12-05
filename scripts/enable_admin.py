"""Enable identity administration on an existing disposable lab without reset.

Keycloak's documented offline recovery procedure is used for this one-time
migration. Requires explicit host Docker access; never run inside a workload.
"""
import json
import os
from pathlib import Path
import secrets
import shlex
import subprocess
import sys
import uuid

root = Path(__file__).resolve().parents[1]
compose = shlex.split(sys.argv[1] if len(sys.argv) > 1 else "docker compose")
recovery_client = f"lab-recovery-{uuid.uuid4()}"
recovery_secret = secrets.token_urlsafe(32)
env = {**os.environ, "TESTBED_RECOVERY_SECRET": recovery_secret}
realm = json.loads((root / "infra/keycloak/realm.json").read_text())

def run(*args, **kwargs):
    return subprocess.run([*compose, *args], check=True, **kwargs)

run("stop", "keycloak")
try:
    run("run", "--rm", "--no-deps", "-e", "TESTBED_RECOVERY_SECRET", "keycloak",
        "bootstrap-admin", "service", "--client-id", recovery_client,
        "--client-secret:env", "TESTBED_RECOVERY_SECRET", "--no-prompt", env=env)
finally:
    run("up", "-d", "--no-deps", "--wait", "--wait-timeout", "180", "keycloak")

payload = {"recovery_client": recovery_client, "recovery_secret": recovery_secret,
           "user": next(u for u in realm["users"] if u["username"] == "identity-admin"),
           "console_client": next(c for c in realm["clients"] if c["clientId"] == "fakews-console"),
           "provider": realm["components"]["org.keycloak.keys.KeyProvider"][0]}
try:
    run("exec", "-T", "api", "python", "-c", (root / "scripts/provision_admin.py").read_text(),
        input=json.dumps(payload), text=True)
except subprocess.CalledProcessError:
    raise SystemExit(f"Provisioning failed. Inspect local logs and remove any remaining temporary client {recovery_client}; no secret was printed.") from None
run("up", "-d", "--no-deps", "--wait", "admin-gateway", "gateway")
print("FakeWS console ready at http://localhost:8081/")
