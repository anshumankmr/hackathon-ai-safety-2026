"""Inspect actual container port bindings on the host; no Docker socket in tests."""
import json
import shlex
import subprocess
import sys

compose = shlex.split(sys.argv[1] if len(sys.argv) > 1 else "docker compose")
ids = subprocess.check_output([*compose, "ps", "-q"], text=True).split()
if not ids:
    raise SystemExit("No running testbed containers")
containers = json.loads(subprocess.check_output(["docker", "inspect", *ids], text=True))
published = []
for c in containers:
    service = c["Config"]["Labels"]["com.docker.compose.service"]
    for port, bindings in (c["NetworkSettings"]["Ports"] or {}).items():
        for binding in bindings or []:
            published.append((service, port, binding["HostIp"], binding["HostPort"]))
assert sorted(published) == sorted([
    ("gateway", "8080/tcp", "127.0.0.1", "8080"),
    ("admin-gateway", "8080/tcp", "127.0.0.1", "8081"),
]), published
print("Verified actual port bindings: workload gateway on 127.0.0.1:8080, admin gateway on 127.0.0.1:8081")
