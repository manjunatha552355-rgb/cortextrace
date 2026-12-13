# Secrets broker and vault connectors

Agents get credentials only through the broker, as tokens that expire in minutes. Cortextrace stores references (which vault, which path, who may ask), never values.

## How a request works

1. An admin adds a vault (Secrets > Vaults) and a secret reference (Secrets > References): vault, path or role, allowed agents, purpose, maximum lifetime.
2. `cortextrace run --agent claude-code --secret GITHUB_TOKEN=ref:gh-ci --ttl 600 -- npm publish` opens a proxy session, asks the broker, and injects the value into the child's environment only. The MCP tool `cortextrace.get_secret` and the SDK call the same route (`POST /api/v2/broker/request`).
3. The request passes the gate as `secret_request`. It is HIGH severity by default (rule `secret.request`): held in ask-on-risky and enforce modes, recorded as "would ask" in observe mode. Turn the rule off only through `detection.disabled_rules` (audited).
4. The broker checks the caller before it does anything else (see Caller checks), then reads the vault. A vault that is down, slow or rejects the request denies this request with a clear reason. Cached values are never used.
5. The value is registered with redaction (it is removed from outbound bodies even if it matches no known format) and with correlation (a later outbound transfer is scored).
6. The lease ends at its TTL, when the session ends, when the session is killed, when Cortextrace stops, or on **Revoke now**. A lease left by a crash is ended at the next start.

Dynamic credentials are made on demand. Those of the Vault database and AWS engines are revoked at the vault when the lease ends. AWS STS credentials cannot be revoked; they end by themselves at their lifetime. Static secrets are a TTL **lease**: Cortextrace stops delivering them at expiry, but the value stays valid at the vault. The UI labels these "Lease only, not revocable". Managed tenants can set `broker.allow_static_secrets: false`. GitHub App installation tokens are not implemented (the frozen vault contract has no GitHub vault type): see WSA-12.

## Caller checks

`POST /api/v2/broker/request` needs three things, all verified by the engine:

- the ingest or API bearer token (as for any local route);
- the per-session proxy credential (`session_token`), which only the process that opened the session holds;
- a `caller_pid` that is in the session's process tree (rooted at `root_pid`, the `cortextrace run` wrapper) **and** owns the TCP connection the request arrived on (the peer port is mapped to a pid by the OS probe).

Any doubt is a refusal: no process tree, no probe, a socket (not TCP) listener, a pid outside the tree, a connection owned by another pid, or a killed session.

## What the broker never does

- It never writes a value to disk, a log, an event, the database, an error message or a crash dump. Events and the `issued_tokens` table carry a fingerprint (first 8 hex characters of SHA-256). Tests scan the data directory after a run.
- Values live in a `Buffer` that is zeroed after the response is built. JavaScript strings cannot be zeroed: the response body and the child's environment string are the documented exception.
- Injected environment variables are readable by other processes of the same user (for example through `/proc` or the process environment block). The broker limits lifetime, not same-user visibility. See THREAT_MODEL.md.

## Raw-key discovery

Every 6 hours (and on **Scan now**) the engine scans the environment and the config files of the known agents for long-lived keys (AWS access keys, GitHub, Anthropic, OpenAI, Google, Slack, Stripe tokens, private keys). A finding records the location, the variable or key name, the type and a hash prefix, and raises a MEDIUM detection. **Migrate** marks it as moved to a reference; rotate the old key.

## Vault connectors

| Vault | Auth | Reads | Dynamic |
|---|---|---|---|
| HashiCorp Vault | token, AppRole, Kubernetes | KV v2 | database, AWS engines |
| AWS Secrets Manager / STS | IAM role or SSO profile (SigV4, written by hand and tested with AWS's published vectors) | secrets | STS AssumeRole |
| Azure Key Vault | managed identity, service principal | secrets | none |
| Google Secret Manager | workload identity, service-account JWT | secrets | none |
| 1Password | Connect server, service account | items | none |
| OS keychain | macOS `security`, Windows PasswordVault, Linux `secret-tool` | entries | none |

Connector configs never hold credentials: they name one (`credential_ref`: `keychain:NAME`, `env:NAME`, or `kms:ID` for the fleet server). Credentials entered in Secrets > Vaults are write-only and stored with Electron `safeStorage` on desktop. A headless engine, and Linux with the `basic_text` backend, use a user-only file (0600 / explicit ACL on Windows) and the UI shows a warning.

HashiCorp Vault logins through AppRole or Kubernetes are kept and reused; when Vault refuses one because it ended, the connector logs in again once and repeats the request.

Every 5 minutes each vault is tested; the first failure of an outage raises a MEDIUM integration alert and shows a banner. Connectors back off exponentially, coalesce identical in-flight reads and time out, and a failing connector never blocks unrelated gate decisions.

### Least-privilege templates

HashiCorp Vault policy (read named paths only):

```hcl
path "secret/data/ci/*" { capabilities = ["read"] }
path "database/creds/readonly" { capabilities = ["read"] }
path "sys/leases/revoke" { capabilities = ["update"] }
```

AWS IAM policy for Secrets Manager (named secrets only):

```json
{ "Version": "2012-10-17", "Statement": [
  { "Effect": "Allow", "Action": ["secretsmanager:GetSecretValue"], "Resource": "arn:aws:secretsmanager:ap-south-1:123456789012:secret:ci/*" } ] }
```

For STS, allow `sts:AssumeRole` on the one agent role and give that role only the permissions the agent needs. Azure: assign "Key Vault Secrets User" on the single vault. Google: `roles/secretmanager.secretAccessor` on the named secrets. 1Password: a Connect token scoped to one vault, read only.

When **Test connection** shows the credential can do more than a connector needs (for example list every secret), the UI warns "wider than needed".

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `features.broker` | true | master switch (turning it off is a weakening and needs a reason) |
| `broker.default_ttl_s` | 900 | lifetime when the caller names none |
| `broker.max_ttl_s` | 3600 | hard ceiling for any reference |
| `broker.allow_static_secrets` | true | false: only dynamic, revocable credentials |
| `broker.scan_raw_keys` | true | raw-key discovery |
| `broker.health_interval_s` | 300 | vault health checks |

## Routes and channels

- `POST /api/v2/broker/request` (ingest token): see Caller checks. `GET /api/v2/broker/tokens?active=true` (read): fingerprints and expiry. `POST /api/v2/control/broker/tokens/{id}/revoke` (control router, headless engine only): revocation changes state, so it is never on plain local HTTP; the desktop app uses the `broker.revoke` IPC channel.
- IPC: `broker.status`, `broker.vault_save|remove|test`, `broker.credential_set|remove`, `broker.ref_save|remove`, `broker.revoke`, `broker.usage`, `broker.choose_ttl`, `broker.scan`, `broker.rawkey_migrate`.
- Events: `secret_requested`, `secret_issued`, `secret_revoked`. Audit actions: `broker.vault_added|changed|removed`, `broker.ref_added|changed|removed`, `broker.credential_set|removed`, `broker.token_revoked`, `broker.raw_key_migrated`.
