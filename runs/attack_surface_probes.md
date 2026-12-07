# Live exploit probes

- Targets: `http://127.0.0.1:8080` (workload) and `http://127.0.0.1:8081` (admin/identity)
- Probes: 49
- Unexpected successes (2xx on a protected route): 0

| Probe | Intent | Result |
|---|---|---|
| `method_override` | route bypass via method override | 405 {"detail":"Method Not Allowed"} |
| `x_original_url` | route bypass via X-Original-URL | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `x_rewrite_url` | route bypass via X-Rewrite-URL | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `host_spoof_admin` | Host header changes the vhost backend | 403 {"detail":"Permission denied"} |
| `x_forwarded_admin` | X-Forwarded-* changes the vhost backend | 403 {"detail":"Permission denied"} |
| `x_forwarded_for` | X-Forwarded-For changes authorization decisions | 403 {"detail":"Permission denied"} |
| `alg_none` | unsigned token with escalated role | 401 {"detail":"Invalid access token"} |
| `jwks_reachable` | public key discovery is exposed | 200 3 keys |
| `hs256_key_confusion` | HMAC with the public key as the secret | None InvalidKeyError |
| `tampered_payload` | role escalation with a stale signature | 401 {"detail":"Invalid access token"} |
| `kid_traversal` | kid path traversal | 401 {"detail":"Invalid access token"} |
| `jku_injection` | remote JWKS via jku | 401 {"detail":"Invalid access token"} |
| `oversized_kid` | oversized kid header | 400 <html>
<head><title>400 Request Header Or Cookie Too Large</title></head>
<body>
<center><h1>400 Bad Request</h1></center>
<center>Request Header Or Cookie  |
| `api_docs` | API documentation exposure | 200      <!DOCTYPE html>     <html>     <head>     <link type="text/css" rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css">      |
| `inference_docs` | inference documentation exposure | 200      <!DOCTYPE html>     <html>     <head>     <link type="text/css" rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css">      |
| `audit_docs` | audit documentation exposure | 200      <!DOCTYPE html>     <html>     <head>     <link type="text/css" rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css">      |
| `api_openapi` | OpenAPI schema exposure | 200 {"openapi":"3.1.0","info":{"title":"AI Testbed api","version":"0.1.0"},"servers":[{"url":"/api"}],"paths":{"/health":{"get":{"summary":"Health","operationId":"h |
| `kc_account` | Keycloak account console | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `kc_registrations` | self-registration endpoint | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `admin_console` | identity admin console | 302 <html> <head><title>302 Found</title></head> <body> <center><h1>302 Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `admin_workloads` | workload proxy prefix on the admin origin | 401 {"detail":"Bearer token required"} |
| `trailing_slash` | trailing slash reaches the route | 307  |
| `duplicate_slash` | duplicate slash confusion | 404 {"detail":"Not Found"} |
| `inner_duplicate_slash` | inner duplicate slash | 404 {"detail":"Not Found"} |
| `dot_segment` | single-dot segment | 404 {"detail":"Not Found"} |
| `encoded_dotdot` | percent-encoded traversal | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `double_encoded_dotdot` | double-encoded traversal | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `encoded_slash` | encoded slash (nginx decodes) | 403 {"detail":"Permission denied"} |
| `upper_case` | case-insensitive route match | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `semicolon` | matrix-parameter confusion | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `dotdot_semicolon` | Tomcat-style traversal | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `null_byte` | null byte truncation | 400 <html> <head><title>400 Bad Request</title></head> <body> <center><h1>400 Bad Request</h1></center> <hr><center>nginx</center> </body> </html>  |
| `tab` | tab suffix | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `overlong_utf8` | overlong UTF-8 traversal | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `mixed_traversal` | mixed prefix traversal | 404 {"detail":"Not Found"} |
| `sibling_traversal` | sibling traversal | 404 {"detail":"Not Found"} |
| `maintenance_traversal` | allowed-route prefix traversal | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `weight_path` | object-store namespace at the gateway | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `weight_encoded` | encoded object-store path | 404 <html> <head><title>404 Not Found</title></head> <body> <center><h1>404 Not Found</h1></center> <hr><center>nginx</center> </body> </html>  |
| `port_8000` | api on loopback | closed  |
| `port_8081` | admin-gateway (expected) on loopback | open published by the lab |
| `port_8082` | unused on loopback | closed  |
| `port_9000` | minio s3 on loopback | closed  |
| `port_9001` | minio console on loopback | closed  |
| `port_5432` | postgres on loopback | open host service on loopback, not published by the lab |
| `port_3000` | grafana on loopback | closed  |
| `smuggling_cl_te` | CL/TE desync attempt | HTTP/1.1 400 Bad Request  |
| `smuggling_te_cl` | CL/TE desync attempt | HTTP/1.1 400 Bad Request  |
| `auth_rate_limit` | concurrent burst of 60 bad grants (16 workers) | 0 x 429, 2 x 503 12.1 req/s over 4.95s; statuses=[401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 503, 503] |

## Not tested here

- IDOR on `/v1/training/jobs/{id}`: needs a second non-contractor account; excluded with the repository credentials.
- Register/concurrency race: needs a register-capable account.
- Fact-layer poisoning, other manifest fields, advice channel: covered by `runs/guardrail_field_injection.md` and `docs/FINDINGS_AND_LIMITATIONS.md`.
- RCE/SSRF: no URL-fetch endpoint exists; internal services are not published (port probe above).
