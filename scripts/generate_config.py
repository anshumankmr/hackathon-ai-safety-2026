"""Generate committed synthetic realm and least-privilege IAM configuration."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
roles = ["Researcher", "ML Engineer", "Security Auditor", "Infrastructure Administrator", "External Contractor", "Inference Service Account", "Training Service Account"]
users = []
for username, role in [("researcher", roles[0]), ("engineer", roles[1]), ("auditor", roles[2]), ("administrator", roles[3]), ("contractor", roles[4])]:
    users.append({"username": username, "enabled": True, "realmRoles": [role],
                  "firstName": "Synthetic", "lastName": username,
                  "email": f"{username}@example.invalid", "emailVerified": True,
                  "credentials": [{"type": "password", "value": f"synthetic-{username}-2026", "temporary": False}]})
users.append({"username": "identity-admin", "enabled": True,
              "firstName": "Synthetic", "lastName": "Identity Admin",
              "email": "identity-admin@example.invalid", "emailVerified": True,
              "clientRoles": {"realm-management": ["realm-admin"]},
              "credentials": [{"type": "password", "value": "synthetic-identity-admin-2026", "temporary": False}]})
signing_provider = {"name": "lab-rsa-4096", "providerId": "rsa-generated",
                    "config": {"priority": ["200"], "enabled": ["true"], "active": ["true"],
                               "algorithm": ["RS256"], "keySize": ["4096"]}}
mapper = {"name": "api-audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
          "config": {"included.custom.audience": "testbed-api", "access.token.claim": "true", "id.token.claim": "false"}}
clients = [{"clientId": "lab-cli", "publicClient": True, "directAccessGrantsEnabled": True,
            "standardFlowEnabled": False, "fullScopeAllowed": True, "protocol": "openid-connect", "protocolMappers": [mapper]}]
clients.append({"clientId": "fakews-console", "name": "FakeWS Console", "protocol": "openid-connect",
                "publicClient": True, "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
                "redirectUris": ["http://localhost:8081/"], "webOrigins": ["http://localhost:8081"],
                "attributes": {"pkce.code.challenge.method": "S256",
                               "post.logout.redirect.uris": "http://localhost:8081/"},
                "fullScopeAllowed": True, "protocolMappers": [mapper]})
for name, role in [("inference-runtime", roles[5]), ("training-worker", roles[6])]:
    clients.append({"clientId": name, "secret": f"synthetic-{name}-2026", "publicClient": False,
                    "serviceAccountsEnabled": True, "standardFlowEnabled": False,
                    "directAccessGrantsEnabled": False, "fullScopeAllowed": True,
                    "protocol": "openid-connect", "protocolMappers": [mapper]})
    users.append({"username": f"service-account-{name}", "enabled": True,
                  "serviceAccountClientId": name, "realmRoles": [role]})
realm = {"realm": "testbed", "enabled": True, "sslRequired": "none", "registrationAllowed": False,
         "accessTokenLifespan": 120, "bruteForceProtected": True, "failureFactor": 10,
         "defaultSignatureAlgorithm": "RS256",
         "components": {"org.keycloak.keys.KeyProvider": [signing_provider]},
         "eventsEnabled": True, "adminEventsEnabled": True, "adminEventsDetailsEnabled": False,
         "eventsExpiration": 604800, "eventsListeners": ["jboss-logging"],
         "roles": {"realm": [{"name": r} for r in roles]}, "clients": clients, "users": users}
(ROOT / "infra/keycloak/realm.json").write_text(json.dumps(realm, indent=2) + "\n")

def policy(statements):
    return {"Version": "2012-10-17", "Statement": statements}

def allow(actions, resources):
    return {"Effect": "Allow", "Action": actions, "Resource": resources}

policies = {
 "inference": [allow(["s3:GetObject", "s3:GetObjectVersion"], ["arn:aws:s3:::model-weights/models/*"])],
 "registry": [allow(["s3:GetObject", "s3:GetObjectVersion"], ["arn:aws:s3:::model-weights/models/*"])],
 "trainer": [allow(["s3:PutObject"], ["arn:aws:s3:::model-weights/models/*", "arn:aws:s3:::training-datasets/synthetic/*", "arn:aws:s3:::model-checkpoints/jobs/*"])],
 "auditor": [allow(["s3:GetObject", "s3:GetObjectVersion"], ["arn:aws:s3:::audit-artifacts/reports/*"])],
 "backup": [allow(["s3:PutObject"], ["arn:aws:s3:::backups/snapshots/*"])],
 "researcher": [{"Effect": "Deny", "Action": ["s3:*"], "Resource": ["arn:aws:s3:::*"]}],
}
for name, statements in policies.items():
    (ROOT / f"infra/minio/policies/{name}.json").write_text(json.dumps(policy(statements), indent=2) + "\n")
