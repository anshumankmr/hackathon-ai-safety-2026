# Executed security simulations

Run `make simulate` against the already running local FakeWS stack. This executes
real requests against Keycloak, the workload APIs, MinIO, PostgreSQL and Prometheus.
It does not generate hypothetical facilities or labels from the seed datasets.

Each run creates a timestamped directory in `reports/simulations/`:

| Evidence | Meaning |
|---|---|
| `d1_runtime_before.json`, `d1_runtime_after.json` | Docker-observed service image IDs, health, port bindings, networks and resource/security settings |
| `d2_executed_scenarios.jsonl` | Collected executable scenario IDs and implementation locations |
| `implementation_hashes.json` | Hashes of the exact host scenario scripts, Compose file and recorder used |
| `observations.jsonl` | Actual HTTP methods/paths/statuses/correlation IDs and S3 operations/statuses/version IDs |
| `d3_observed_results.jsonl` | Observed assertion results for setup, execution and teardown; failures are retained |
| `audit_evidence.jsonl` | Allowlisted application audit records retrieved during the audit scenario; may include earlier lab activity |
| `correlated_audit_evidence.json` | Retrieved audit rows whose correlation IDs match requests in this run |
| `summary.json`, `execution.log` | Run outcome, counts and limitations; pytest tracebacks disabled to avoid credential leakage |
| `checksums.json` | File integrity hashes, not a signature or tamper-proof archive |

Scenarios include normal inference and training, unauthorized role access,
missing/tampered/expired tokens, forged administrator tokens, model object
replacement, denied raw-weight access, storage-prefix isolation, read-only database
access, identity-management separation, role removal, session logout, client-secret
rotation, audit sanitization, monitoring credentials and exposed-route checks.

The object replacement scenario writes a newer invalid version to an existing lab
model key and checks that inference continues using the registered original version.
The lifecycle scenario checks both that a removed role affects newly issued tokens
and that an older offline access token remains usable until expiry. Passing this
test records that revocation limitation; it does not mean immediate revocation works.

The runner creates a short-lived test container with read-only scenario mounts,
streams allowlisted evidence through stdout, and removes it. Temporary users/clients are cleaned up by
their tests; a new trained model, test backup and newer invalid object version remain
in the disposable lab. No volume reset is performed. The maintenance test briefly
disables inference and restores it in a `finally` block.

Expected results are assertions, separate from actual request evidence. A passed
denial assertion is evidence of prevention for that request, not proof of detection.
Audit correlation demonstrates recorded telemetry, not an alert being delivered.
Database checks are represented by executed assertion outcomes; no SQL row contents
are exported. Request/response bodies, credentials, authorization headers, Docker
environment variables and private keys are not captured.

This is an initial software-control experiment suite. Physical entry, personnel
security, host compromise, nation-state capabilities, quantum-safe transport and
full SL5 coverage are not simulated here. D4 remains public source intelligence,
not an output fabricated from these experiments. The earlier `datasets/` seed
records are separate and must not be presented as measured results.
