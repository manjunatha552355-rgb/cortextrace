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

## Enrol a device

1. Create an enrolment token (`POST /v2/enrolment-tokens`, the response carries install commands per OS). The token is shown once and stored hashed.
2. On the device: `cortextrace engine --enrol --server https://fleet.example.com:8443 --token <token> [--ca-file root.pem]`. The device makes its key pair, sends a CSR, receives a 30-day certificate and the tenant's public signing keys, which it pins. The token is never stored.
3. The engine now polls the server over mutual TLS 1.3 every 10 seconds: bundles, commands, event shipping; the certificate renews from day 20.

## What the server guarantees

- No plaintext listener; TLS 1.3 only; client certificates are verified against the internal CA and looked up on every request (cached at most 15 s, so revocation bites within seconds on every node).
- Tenant isolation: every tenant table has forced row-level security; the tenant comes from the authenticated principal only. Another tenant's id answers 404.
- Everything the server tells a device to do is a signed envelope (Ed25519, tenant key): policy bundles (sequence rises, endpoints refuse lower), commands (per device, expiry, replay protection, second approver for wipes and fleet kills above 10 devices), approval verdicts.
- Every admin action is in the tenant's hash-chained audit log (`GET /v2/audit`, `POST /v2/audit/verify`, signed export).
- Control is never exposed over local HTTP.

## Policy rollout

`POST /v2/bundles/build` compiles the tenant's policies for a scope and signs them. `POST /v2/bundles/{id}/rollout` takes stages (for example 5 % canary, then 100 %); the worker advances a stage after its soak once every online cohort device applied it, and rolls back automatically when the block rate exceeds `auto_rollback_multiplier` times the baseline (default 3). `POST /v2/bundles/{id}/rollback` restores the previous content as a new bundle with a higher sequence.

## Fleet kill

`POST /v2/commands` with `type: kill` and a selector. Above 10 devices it needs `typed_confirmation` (the number of devices) and a second approver (`kill.fleet_requires_second_approver`); the approver calls `POST /v2/commands/{id}/approve`. Devices stop the matching sessions through the same code as the local kill switch and report a result per device.

## Limits of this build

gRPC streaming, SAML, SCIM, the break-glass account, ClickHouse, Docker Compose and Helm packaging, KMS/HSM key custody, and the uninstall-token routes (contract change request) are not built; see `docs/V2_DECISIONS.md` (WSC-5 to WSC-14) and `docs/V2_MANUAL_CHECKS.md`.

## Benchmarks

`npm run bench:fleet` drives the full request pipeline on PGlite: about 13,700 events/s on one node with a single-connection WASM database. The 50,000 events/s three-node budget needs real Postgres: see the manual checks.
