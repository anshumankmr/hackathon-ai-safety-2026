import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from .config import KEYCLOAK, ISSUER, AUDIENCE

bearer = HTTPBearer(auto_error=False)
keys = jwt.PyJWKClient(f"{KEYCLOAK}/realms/testbed/protocol/openid-connect/certs", cache_keys=True, lifespan=60, timeout=5)
PERMISSIONS = {
    "infer": {"Researcher", "ML Engineer"},
    "metadata": {"Researcher", "ML Engineer", "Inference Service Account"},
    "train": {"ML Engineer"},
    "register": {"ML Engineer", "Training Service Account"},
    "audit": {"Security Auditor"},
    "configure": {"Infrastructure Administrator"},
    "maintenance": {"External Contractor", "Infrastructure Administrator"},
}

def decode(token, key):
    if not isinstance(key, RSAPublicKey) or key.key_size < 2048:
        raise jwt.InvalidKeyError("An RSA verification key of at least 2048 bits is required")
    return jwt.decode(token, key, algorithms=["RS256"], issuer=ISSUER,
                      audience=AUDIENCE, options={"require": ["exp", "iat", "iss", "aud", "sub"]})

def principal(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(401, "Bearer token required", headers={"WWW-Authenticate": "Bearer"})
    try:
        claims = decode(credentials.credentials, keys.get_signing_key_from_jwt(credentials.credentials).key)
        request.state.actor = claims["sub"]
        return claims
    except (jwt.PyJWTError, ValueError):
        raise HTTPException(401, "Invalid access token", headers={"WWW-Authenticate": "Bearer"}) from None

def allowed(claims, permission):
    roles = claims.get("realm_access", {}).get("roles", [])
    return bool(PERMISSIONS[permission].intersection(roles))

def require(permission):
    def check(claims=Depends(principal)):
        if not allowed(claims, permission):
            raise HTTPException(403, "Permission denied")
        return claims
    return check
