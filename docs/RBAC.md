# Permission matrix

Roles are case-sensitive Keycloak realm roles. A dash means denied. Roles do not inherit permissions from other roles.

| Role | Infer | Metadata | Submit/status own jobs | Register own ready job | Audit read | Config read/write | Cooling status |
|---|---|---|---|---|---|---|---|
| Researcher | yes | yes | — | — | — | — | — |
| ML Engineer | yes | yes | yes | yes | — | — | — |
| Security Auditor | — | — | — | — | yes | — | — |
| Infrastructure Administrator | — | — | — | — | — | yes | yes |
| External Contractor | — | — | — | — | — | — | yes |
| Inference Service Account | — | yes | — | — | — | — | — |
| Training Service Account | — | — | — | ready worker jobs | — | — | — |

The administrator's explicit interface toggles inference availability; it does not grant Docker, Keycloak admin, database administration or MinIO root access. Contractor maintenance is a read-only cooling simulation. The training service registers worker-generated jobs, including the bootstrap job. The inference process validates caller JWTs and uses its own separate storage identity; it does not need a service token for local ONNX execution.

| MinIO identity | Permitted operations | Object scope |
|---|---|---|
| lab-inference | GetObject/GetObjectVersion | model-weights/models/* |
| lab-registry | GetObject/GetObjectVersion | model-weights/models/* |
| lab-trainer | PutObject | model-weights/models/*, training-datasets/synthetic/*, model-checkpoints/jobs/* |
| lab-auditor | GetObject/GetObjectVersion | audit-artifacts/reports/* |
| lab-backup | PutObject | backups/snapshots/* |
| lab-researcher | Explicit deny all | all buckets |

All other operations are implicitly denied, including listing, deleting and policy changes. No public bucket policies or artifact download API exist. All five buckets have S3 versioning enabled. Audit-artifacts and backups are reserved scopes; no automated backup or audit-export service is included. Audit records themselves reside in PostgreSQL. The lab-auditor, lab-backup and lab-researcher credentials are synthetic test identities, not issued to human JWT holders. There is no automatic linkage between a Keycloak human role and a MinIO access key.

MinIO root credentials exist only on MinIO and its short-lived initializer. Monitoring has its own bearer secret. Audit ingestion and native MinIO webhooks have different secrets. Workload secrets and database grants are separate per service; the repository deliberately contains their synthetic values for reproducibility.


Identity administration is a separate permission plane: the `identity-admin` user has the Keycloak `realm-management/realm-admin` client role and no workload roles. It can manage the testbed realm, grant workload roles and rotate signing keys through the localhost-only admin gateway on 8081. The application Infrastructure Administrator role still only authorizes application configuration/maintenance. The identity admin does not automatically gain MinIO root access. See [admin operations](ADMIN.md).
