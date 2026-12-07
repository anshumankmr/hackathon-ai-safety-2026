#!/usr/bin/env bash
# Live testbed moment for the demo: same request, two roles, then the audit trail.
# Needs the stack up (make up). Uses only the synthetic lab credentials from docs/API.md.
set -euo pipefail
BASE=${BASE:-http://localhost:8080}

token() {
  curl -fsS "$BASE/v1/auth/token" -d grant_type=password -d client_id=lab-cli \
    -d "username=$1" -d "password=synthetic-$1-2026" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
}
infer() {
  curl -s -w '  -> HTTP %{http_code}\n' "$BASE/v1/inference" -H "Authorization: Bearer $1" \
    -H 'Content-Type: application/json' -d '{"features":[1,2,3,4]}'
}

echo '== 1. Researcher runs inference (allowed)'
infer "$(token researcher)"
echo
echo '== 2. Contractor sends the same request (role has no infer permission)'
infer "$(token contractor)"
echo
echo '== 3. Contractor reads maintenance status (the one thing it may do)'
curl -s -w '  -> HTTP %{http_code}\n' "$BASE/v1/maintenance/status" -H "Authorization: Bearer $(token contractor)"
echo
echo '== 4. Auditor: the denial is in the audit log'
curl -s "$BASE/v1/audit/events?limit=50" -H "Authorization: Bearer $(token auditor)" | python3 -c '
import json, sys
for e in json.load(sys.stdin):
    r = e["record"]
    if r.get("event") == "authorization_denied":
        print("  %s  %s  route=%s  status=%s" % (e["created_at"][:19], r["event"], r.get("route"), r.get("status")))
        break
else:
    print("  no authorization_denied in the last 50 events")
'
