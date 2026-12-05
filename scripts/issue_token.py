"""Obtain a real short-lived lab token. Secrets are entered without echo."""
import argparse
import getpass
import json
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--username", default="researcher")
parser.add_argument("--client-id", default="lab-cli")
parser.add_argument("--service-account", action="store_true")
args = parser.parse_args()
if args.service_account:
    form = {"grant_type": "client_credentials", "client_id": args.client_id,
            "client_secret": getpass.getpass("Client secret: ")}
else:
    form = {"grant_type": "password", "client_id": args.client_id, "username": args.username,
            "password": getpass.getpass("Password: ")}
request = Request("http://localhost:8080/v1/auth/token", data=urlencode(form).encode(),
                  headers={"Content-Type": "application/x-www-form-urlencoded"})
try:
    with urlopen(request, timeout=15) as response:
        result = json.load(response)
except (HTTPError, URLError):
    raise SystemExit("Token request failed. Check credentials and local testbed availability.") from None
print(f"Issued token, expires in {result['expires_in']} seconds. Treat its value as a password.", file=sys.stderr)
print(result["access_token"])
