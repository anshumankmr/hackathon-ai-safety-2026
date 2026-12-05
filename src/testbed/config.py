import os

MODE = os.getenv("MODE", "api")
ISSUER = "http://localhost:8080/auth/realms/testbed"
KEYCLOAK = os.getenv("KEYCLOAK_URL", "http://keycloak:8080/auth")
AUDIENCE = "testbed-api"
DSN = os.getenv("DATABASE_URL", "postgresql://control:synthetic-control@postgres/testbed")
S3_URL = os.getenv("S3_URL", "http://minio:9000")
AUDIT_URL = os.getenv("AUDIT_URL", "http://audit:8000/internal/events")
