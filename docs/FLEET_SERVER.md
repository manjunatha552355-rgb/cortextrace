# Fleet server (v2, WS-C)

A self-hosted server that enrols devices, distributes signed policy and collects events. Source: `server/`; endpoint side: `src/fleet/`; API: `src/contracts/fleet.ts` and `docs/fleet-openapi.json`.

## Run it

```
export CORTEXTRACE_SERVER_KEK=$(openssl rand -base64 32)   # 32-byte key-encryption key; keep it safe, losing it loses the CA and tenant keys
node server/main.ts config.yaml
```

Minimal `config.yaml` (all keys in `server/config.ts`):

```yaml
public_url: https://fleet.example.com:8443
hostnames: [fleet.example.com]
storage: { postgres_url: postgres://ct_owner:...@db/cortextrace }   # Postgres 16+; pglite_dir is for evaluation only
tenancy: { mode: single }          # multi enables MSP child tenants
bootstrap: { tenant_name: Acme, owner_email: you@acme.example }
oidc: { issuer: https://idp.example.com, client_id: cortextrace, client_secret_env: CT_OIDC_SECRET, group_roles: { sec-admins: admin } }
```

First start creates the root and issuing CA (keys sealed with the KEK under `data/ca/`), the first tenant, and prints a 24-hour bootstrap admin API key once. The database user in `postgres_url` owns the schema and runs migrations; requests run as the `ct_app` role with row-level security.

Several server processes may start at the same time: migrations, the CA and the first tenant are made by one of them while the others wait, and a server that starts before its database waits up to 60 seconds for it. Decision WSC-44.

### The server's certificate

Without your own certificate the server makes one from its internal CA and renews it before it ends. The root certificate stays the same; it is in `data/ca/root.crt` (in the container `/data/ca/root.crt`). Browsers show a warning until you trust that root. With your own certificate (`tls.cert_file`, `tls.key_file`) nothing has to be trusted on the devices.

## People

Signing in is not enough: a person also needs an account and a role.

- **By email.** An owner binds a role to `user:<email>` (console: Users and roles, or `POST /v2/role-bindings`). An address the server does not know gets an account; the identity is attached at the first sign-in with that verified email. Audited as `user.invited`.
- **SCIM 2.0.** `/scim/v2/Users` and `/scim/v2/Groups` accept an API key with the scope `admin` that an owner created (Users and roles > API keys), or the bootstrap key. Any other key or a console session is refused, because SCIM can decide who is in an admin group. Decision WSC-49.

## Secrets for the configuration

`config.yaml` names environment variables (`client_secret_env`, `CORTEXTRACE_CLICKHOUSE_PASSWORD` and others). With Compose, put them into `deploy/secrets/server.env` (optional file, `NAME=value`). With Helm, put them into a Secret and name it in `server.envFromSecret`.

## Enrol a device

1. Create an enrolment token (`POST /v2/enrolment-tokens`, the response carries install commands per OS). The token is shown once and stored hashed.
2. On the device, run the printed command. Desktop app (Windows, macOS, Linux): `Cortextrace --enrol --server=https://fleet.example.com:8443 --token=<token> --ca-sha256=<fingerprint>`. Without a screen: `cortextrace engine --enrol --server … --token … --ca-sha256 …`. The fingerprint names the server's own root certificate, so the first connection is already checked; it is left out when the server has a publicly trusted certificate, and `--ca-file root.crt` works too. The device makes its key pair, sends a CSR, receives a 30-day certificate and the tenant's public signing keys, which it pins. The token is never stored.
3. The engine now polls the server over mutual TLS 1.3 every 10 seconds: bundles, commands, event shipping; the certificate renews from day 20.

## What the server guarantees

- No plaintext listener; TLS 1.3 only; client certificates are verified against the internal CA and looked up on every request (cached at most 15 s, so revocation bites within seconds on every node).
- Tenant isolation: every tenant table has forced row-level security; the tenant comes from the authenticated principal only. Another tenant's id answers 404.
- Everything the server tells a device to do is a signed envelope (Ed25519, tenant key): policy bundles (sequence rises, endpoints refuse lower), commands (per device, expiry, replay protection, second approver for wipes and fleet kills above 10 devices), approval verdicts.
- Every admin action is in the tenant's hash-chained audit log (`GET /v2/audit`, `POST /v2/audit/verify`, signed export).
- Control is never exposed over local HTTP.

## Policy rollout

`POST /v2/bundles/build` compiles the tenant's policies for a scope and signs them. `POST /v2/bundles/{id}/rollout` takes stages (for example 5 % canary, then 100 %); the worker advances a stage after its soak once every online cohort device applied it, and rolls back automatically when the block rate exceeds `auto_rollback_multiplier` times the baseline (default 3). `POST /v2/bundles/{id}/rollback` restores the previous content as a new bundle with a higher sequence.

On the device the bundle is binding: gate, approval and kill settings show as "Managed by your organisation" and cannot be changed there, policies made on the device are not used, and a policy you take out of the bundle is removed. Decision WSC-43.

## Fleet kill

`POST /v2/commands` with `type: kill` and a selector. Above 10 devices it needs `typed_confirmation` (the number of devices) and a second approver (`kill.fleet_requires_second_approver`); the approver calls `POST /v2/commands/{id}/approve`. Devices stop the matching sessions through the same code as the local kill switch and report a result per device.

## Approvals and provider callbacks

A connected device forwards each held action to the server (the target is redacted first), so it can be decided in the console. The decision returns as a signed verdict within about 2 seconds. Whoever decides first wins, on the device or in the console; a console decision that came too late is audited as `approval.verdict_not_applied`. A question asked in the console appears on the device, and the answer comes back. Buttons in Slack and Teams, ticket webhooks and canary hits use `POST /v2/integrations/{type}/callback`, which must be reachable by the provider: see `docs/INTEGRATIONS.md`. Decision WSC-40.

## Incidents

Events at MEDIUM and above are grouped into incidents as they arrive: the same session; the same person and agent within `incidents.window_min` (default 30); or, for HIGH and CRITICAL, a shared destination, domain, file hash, package or canary. `incidents.sla_minutes` sets the time to acknowledge. Closed incidents are deleted after `retention.events_days` unless a legal hold applies. Decision WSC-41.

## Device audit logs

Devices ship their hash-chained audit log in signed segments. The server refuses a segment that does not continue its copy, so a log rewritten on the device is noticed. Decision WSC-38.

## CI jobs

```yaml
ci:
  repos:
    - { provider: github, match: "acme/*" }               # tenant_id is needed when the server has more than one tenant
    - { provider: gitlab, match: "acme/payments" }
  gitlab_issuers: ["https://gitlab.example.com"]
```

A job exchanges its provider's OIDC token for a 15-minute credential that can only send events. Repositories not listed are refused. Decision WSC-39.

## Container images

No image is published. Build `deploy/Dockerfile.server` and push it to your registry; Compose builds it by itself, and the Helm chart asks for `image.repository`. Decision WSC-42.

## Signing keys in KMS or an HSM

```yaml
signing:
  provider: aws_kms                  # local (default) | command | aws_kms
  aws_kms: { region: eu-west-1, key_id: "alias/cortextrace-{tenant_id}" }   # Ed25519 key (ECC_NIST_EDWARDS25519); AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN from the environment
# provider: command
# command: { path: /usr/local/bin/ct-hsm-sign, args: [--tenant, "{tenant_id}"], env: [HSM_PIN] }   # `<cmd> public-key` and `<cmd> sign` (message on stdin, base64 on stdout)
```

New tenants (and a rotated key) get their key from the provider; the private key is never stored in Postgres. Every signature is verified against the public key before it is used. To move an existing tenant, rotate its signing key; the old public key stays published so endpoints keep verifying older envelopes. Decision WSC-22.

## Kubernetes (Helm)

`deploy/helm/cortextrace` runs the server with one replica by default, because the data volume (CA, keys, objects) is `ReadWriteOnce`. For two or more replicas give it a `ReadWriteMany` volume (`persistence.accessMode`); the chart refuses the combination that cannot work. `image.repository` is required, no image is published. `scripts/k8s-e2e.sh` installs the server and the engine DaemonSet on a kind cluster and checks enrolment, events, the admission webhook and a restart; CI runs it.

## Restore drill

The server restores the latest backup of each tenant once a month, and on `POST /v2/backups/verify`, into temporary tables of its own database, checks the audit chain and row counts, and rolls everything back. It needs no second database. Decision WSC-45.

## Events in ClickHouse (large installs)

```yaml
storage:
  postgres_url: postgres://...          # still holds everything except events
  events: clickhouse                     # default: postgres
  clickhouse_url: https://clickhouse.example.com:8443
  clickhouse_database: cortextrace
```

Credentials come from `CORTEXTRACE_CLICKHOUSE_USER` and `CORTEXTRACE_CLICKHOUSE_PASSWORD` (or the `_FILE` variants). At start the server creates the `events` table (daily partitions, ordered by tenant and time, no table TTL: a TTL would delete behind a legal hold) and removes a TTL left by an earlier version; it refuses to start when ClickHouse is unreachable, and `/readyz` reports it. Ingest, the event list, the structured query API, policy hit counts and rollout block rates all use it. Retention is server-driven: the maintenance pass deletes the tenant's events older than `retention.events_days` with one mutation, skipping the users and devices of active legal holds (and everything while a hold on an incident is active); the archive-then-delete export of the Postgres mode does not run. Plain `http://` is accepted only for localhost. Decision WSC-21.

## SAML 2.0 sign-in

```yaml
saml:
  idp_entity_id: https://idp.example.com/entity
  idp_sso_url: https://idp.example.com/sso
  idp_cert_pem: |            # the IdP's signing certificate
    -----BEGIN CERTIFICATE-----
    ...
  sp_entity_id: https://fleet.example.com/sp      # also the audience the assertion must name
  groups_attribute: groups
  group_roles: { sec-admins: admin }
```

Register `https://fleet.example.com:8443/v2/auth/saml/acs` as the assertion consumer URL (HTTP-POST binding) and open `/v2/auth/saml/login`. The server sends an AuthnRequest and only accepts a response that answers it: the assertion must be signed, name this server as audience, be inside its validity window, answer a request this server sent (once) and not have been seen before; one assertion per response. IdP-initiated login is refused. Decision WSC-20.

## Uninstall tokens, bundle long-poll, custom roles

- `POST /v2/devices/{id}/uninstall-token` (owner or admin, recent re-authentication, `reason` required) returns a one-time token valid 30 minutes; the device presents it with `POST /v2/devices/self/uninstall-token/consume`. Both calls are audited. Decision WSC-17.
- `GET /v2/devices/self/bundles?wait=30&have=<version>` holds the request until the device's bundle set differs from `have` (the `version` of the previous answer) or the wait ends; without `wait` it answers at once. Decision WSC-18.
- `/v2/roles` creates, lists, changes and deletes custom roles. A role lists route operations; `effect: deny` removes them from everything else a person has. Roles cannot contain identity operations, and a change that would leave no administrator able to use every admin operation is refused. Decision WSC-19.

## Web console

The server serves the browser console under `/console/` (`console: {enabled, dir}` in config; build it with `npm run build:console`). It signs in through the OIDC and SAML routes above and calls the same `/v2` API with the session token. See `docs/CONSOLE.md`.

## Limits of this build

gRPC streaming is not served (the HTTPS channel with long-poll replaces it, WSC-5, WSC-18). AWS credentials for KMS come from environment variables only. CI runs the fleet tests on Postgres 16 and ClickHouse, the OIDC sign-in on Keycloak and the Helm chart on kind. Real KMS, HSM and SAML IdPs are manual checks; see `docs/V2_DECISIONS.md` (WSC-5 to WSC-48) and `docs/V2_MANUAL_CHECKS.md`.

## Benchmarks

`npm run bench:fleet` drives the full request pipeline on PGlite: about 13,700 events/s on one node with a single-connection WASM database. The 50,000 events/s three-node budget needs real Postgres: see the manual checks.
