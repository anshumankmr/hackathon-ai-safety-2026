# Identity administration and token issuance

The **FakeWS** cloud-style administration console is available at:

**http://localhost:8081/**

The native Keycloak console remains available under Advanced identity settings at `http://localhost:8081/auth/admin/testbed/console/`.

Disposable account: **identity-admin**, password **synthetic-identity-admin-2026**.

The console manages the testbed realm: users and credentials, realm/client role mappings, groups, clients and service accounts, client secrets, sessions, token lifetimes, signing keys, authentication configuration, and login/administrative events. FakeWS is a buildless local HTML/CSS/JavaScript interface using Keycloak’s administration APIs. Authentication uses authorization code with S256 PKCE; Keycloak remains the authority for every privileged operation. The native Keycloak UI is retained for advanced configuration. Its realm-management `realm-admin` role is deliberately separate from the application `Infrastructure Administrator` role. Identity administration can grant application roles and change realm security settings; treat it as the owner of the identity boundary. It has no automatic application inference/audit privileges or MinIO root credentials. Other users and service accounts are denied the identity-management REST API.

Only the dedicated loopback admin gateway exposes testbed administration. The workload gateway on port 8080 still rejects `/auth/admin/...`. Master realm administration is not proxied. Keycloak authorizes admin API requests; localhost binding is an additional reachability constraint, not authentication. FakeWS uses the `fakews-console` public OIDC client, browser authorization code flow with S256 PKCE, an exact localhost redirect URI and the public issuer on port 8080. Access/refresh tokens are held only in tab memory; sessionStorage holds transient state/verifier material for the login redirect, removed on return. Reload requires sign-in again (an existing Keycloak browser session can provide SSO). A strict self-only script policy blocks inline/external scripts and framing; JSON values are HTML-escaped before rendering. Both ports use development HTTP.

## Start or upgrade

For a fresh lab, `make setup && make up` imports the realm, identity-admin user and RSA-4096 provider automatically. Run `make build` after editing images/configuration.

An existing PostgreSQL volume ignores realm-import changes. Preserve its jobs/artifacts and enable the new admin configuration with:

```sh
# Build only changed images; MinIO sources do not need rebuilding.
docker-compose build keycloak gateway admin-gateway api inference audit trainer test-runner
make up
make admin-setup
```

`make admin-setup` briefly stops Keycloak, uses its documented offline recovery command to create a random temporary master service client, restarts Keycloak, creates the realm admin if absent, grants its realm-management role, adds the RSA-4096 signing provider and enables admin events. It removes the recovery client in a finally block. Its random secret is passed through environment/stdin, never printed or stored in the repository. No volume reset, database edits or artifact deletion occurs. The script preserves an existing identity-admin password. If recovery fails before the provisioning script can run, remove the reported temporary recovery client after recovering Keycloak; do not leave recovery identities installed. This is an explicit host-owner migration, not a mechanism available to workload users.

In FakeWS, use the sidebar for Users, Roles & permissions, Service clients, Active sessions, Tokens & signing keys, and Audit events. Create users, assign workload roles, reset passwords, create service clients, assign service-account permissions, rotate/copy client secrets, revoke sessions, and issue/copy access tokens through these views. Credential display/copy is explicit; data comes from live APIs. New service clients receive the testbed-api audience but no workload roles. The UI confirms destructive actions.

In the advanced native console:

- **Users**: create users, set Credentials, assign Role mapping, inspect/logout sessions.
- **Realm roles**: inspect the seven workload roles; grant only the required permissions.
- **Clients**: configure clients, service accounts, scopes and credentials; rotate client secrets under Credentials.
- **Realm settings → Keys**: inspect signing providers and public keys. Keep active RSA signing keys at 4096 bits or above; API verifiers reject RSA below 2048 and reject non-RS256 algorithms. Changing algorithm without updating verifiers intentionally fails closed.
- **Realm settings → Tokens**: adjust lifetimes (default access-token lifetime is 120 seconds).
- **Events**: inspect login events and administrative actions. Admin event request-body detail logging is disabled to avoid storing credential payloads.

## Obtain a real token

The Tokens & signing keys view can issue real workload tokens after a user authenticates with a username/password. It also offers an explicit copy action for the current console session token. The UI manages identities and issuance policy. Actual usable tokens are issued by Keycloak following authentication; typing arbitrary claims or generating your own signing key does not confer access.

```sh
make token LAB_USER=researcher
make token LAB_USER=identity-admin
# Equivalent helper, usable without installing Python dependencies:
python3 scripts/issue_token.py --username engineer
python3 scripts/issue_token.py --service-account --client-id training-worker
```

The CLI helper prompts without echo for the password/client secret, writes the access token to stdout and expiry information to stderr. It does not save tokens. Copying its output intentionally reveals a bearer credential; do not put it in logs or commit it. Identity-admin tokens carry realm-management privileges but no workload roles by default. Browser admin-console tokens remain under Keycloak's browser flow.

Logout/revocation removes sessions and prevents refresh. Workload APIs validate JWTs offline: a previously issued access token remains usable until expiry (up to 120 seconds at the default lifetime). Removing a role affects newly issued tokens. Session logout does not retroactively change a signed JWT. For immediate access-token revocation, token introspection or an application revocation store must be added; neither is claimed here. Likewise, rotating a client secret prevents new grants with the old secret; existing access tokens retain their bounded lifetime. Verify these semantics in `test_user_role_and_session_lifecycle`.

## Cryptography and scope

New access tokens use RS256 with an RSA-4096 key generated inside Keycloak. Keycloak 26.1.4 supports generated RSA-2048 and RSA-4096 keys (RSA-3072 is not a supported provider option in this release). Existing RSA-2048 verification keys can remain while old tokens expire; public keys expose no private key material. Private signing keys persist in the Keycloak database, not source files. This exceeds the requested RSA-2048 minimum but is **not post-quantum cryptography**. RSA signing protects token authenticity, not HTTP transport or stored artifact confidentiality. SHA-256 verifies registered model identity; it is not encryption.

NIST FIPS 204 standardizes ML-DSA for post-quantum signatures. This pinned Keycloak/PyJWT integration does not implement or validate ML-DSA JWTs or hybrid post-quantum TLS. Claiming quantum-safe operation would require interoperable issuer, JOSE, verifier, transport and key-management support plus separate tests. References: [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [Keycloak admin recovery](https://www.keycloak.org/server/bootstrap-admin-recovery), [separate admin hostname](https://www.keycloak.org/server/hostname).

The host owner, Docker administrators and people who know these documented synthetic passwords are trusted lab operators. Docker socket access can bypass application boundaries by reading volumes/environment variables. Stronger cryptography does not change that. The tests exercise client-level permission boundaries; they do not prove container-escape resistance, production security, comprehensive penetration-test coverage or resistance to an operator with host control.
