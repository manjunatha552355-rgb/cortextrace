# 12. Connect your security tools

[Guide home](README.md) · Previous: [11. Kubernetes, CI and the command line](11-kubernetes-ci.md) · Next: [13. Feature reference](13-feature-reference.md)

CortexTrace is most useful when it feeds the tools your team already works in. This chapter sets up each connection, starting with the one that removes the most risk: your vault.

**One rule everywhere.** A configuration never holds a password or key. It names where the credential is kept: `env:NAME` (an environment variable), `keychain:NAME` (the operating system's keychain) or `kms:ID` (the fleet server).

## Vaults: give agents keys that expire

![The Vaults tab with HashiCorp Vault, AWS STS and AWS Secrets Manager connected](images/vaults.png)

An agent that holds a long-lived key can lose it in a single bad prompt. With a vault connected, an agent receives a credential for one task, for minutes, and only after the gate agreed.

### HashiCorp Vault

1. In Vault, create a policy that reads only the paths agents need, and an AppRole that uses it:

```
path "secret/data/ci/*"        { capabilities = ["read"] }
path "database/creds/readonly" { capabilities = ["read"] }
path "sys/leases/revoke"       { capabilities = ["update"] }
```

2. In CortexTrace, open **Secrets > Vaults**. Under **Connector credentials**, save the AppRole as `vault-approle`: `{"role_id":"…","secret_id":"…"}`. It goes into the keychain and is never shown again.
3. Under **Add or change a vault**, choose `hashicorp_vault` and fill in:

```
{
  "type": "hashicorp_vault",
  "display_name": "HashiCorp Vault (company)",
  "address": "https://vault.acme.example:8200",
  "namespace": null,
  "auth_method": "approle",
  "mount": "secret",
  "engine": "kv2",
  "role": null,
  "credential_ref": "keychain:vault-approle"
}
```

4. Select **Save**, then **Test connection**. The test also warns you when the login may do more than it needs to.

Sign-in with a token and with a Kubernetes service account works the same way: set `auth_method` to `token` or `kubernetes`.

### AWS

| Vault type | Use it for | Configuration |
|---|---|---|
| `aws_sts` | Short-lived AWS access for an agent | `region`, `role_arn` of a role made for agents |
| `aws_secrets_manager` | Values stored in Secrets Manager | `region`, optional `role_arn` or `profile` |

CortexTrace signs in to AWS with the standard environment variables or an SSO profile of the machine it runs on. Give that identity only `sts:AssumeRole` on the one agent role, and `secretsmanager:GetSecretValue` on the named secrets.

### Azure, Google Cloud, 1Password and the OS keychain

`azure_key_vault` (managed identity or service principal), `gcp_secret_manager` (workload identity or service account), `onepassword` (Connect server or service account) and `os_keychain` are set up the same way. Each comes with a filled-in template.

### Create a reference and use it

![Two secret references: a short-lived AWS role and a token from HashiCorp Vault](images/secrets.png)

A **reference** says which secret, which agents may ask for it, why, and for how long. Under **Secrets > References**, add for example:

| Name | Vault | Path or role | Kind | Agents | Purpose | Lifetime |
|---|---|---|---|---|---|---|
| `aws-deploy` | AWS STS | the agent role's ARN | Dynamic (made on demand) | `claude-code` | Deploy payments-api | 900 s |
| `ci-token` | HashiCorp Vault | `ci/npm#token` | Static (lease only) | `claude-code` | Publish from CI | 600 s |

Start the agent with the references it needs:

```
cortextrace run --agent claude-code --secret AWS=ref:aws-deploy -- claude
cortextrace run --agent claude-code --secret CI_TOKEN=ref:ci-token --ttl 600 -- npm publish
```

The terminal confirms the lease, never the value:

```
cortextrace: AWS injected from aws-deploy, expires 2026-12-13T15:07:57Z (lease only, not revocable at the vault)
```

![The Live tokens tab with two leases counting down](images/live-tokens.png)

**What ends a lease.** Its lifetime, the end of the session, a kill, or **Revoke now**.

| Credential | What happens at the vault when the lease ends |
|---|---|
| Vault database and AWS engines | Revoked at the vault at once |
| AWS STS | Cannot be revoked by anyone; it expires by itself (AWS sets at least 15 minutes) |
| Stored values (KV, Secrets Manager, Key Vault, 1Password, keychain) | CortexTrace stops handing it out; the value itself stays valid until you rotate it |

> **Limits to know.** An injected environment variable can be read by other programs of the same user while the agent runs: the broker limits how long a key is worth stealing, not who sits at the computer. If the vault is down, requests are refused with a clear reason; an old value is never reused.

## SIEM

![SIEM export with Splunk and Elastic connected, showing status, lag and delivered events](images/siem.png)

**SIEM export** sends events in the open OCSF 1.3 format.

| Destination | Type | You need |
|---|---|---|
| Splunk | `splunk_hec` | HTTP Event Collector address and token, index |
| Microsoft Sentinel | `sentinel` | Data collection endpoint and rule, app registration |
| Elastic | `elastic` | Address, index, API key |
| Any syslog receiver | `syslog` | Host and port; RFC 5424 over TLS |
| Anything else | `webhook` | An HTTPS address; every request is signed |

Enter the name and configuration, select **Save destination**, then **Test connection**. Events are delivered at least once and survive restarts. Filters decide the lowest severity and how many Info events to send. What a destination keeps refusing is counted as *dead-lettered*; **Replay last 24 h** sends recent events again after you fixed the cause.

## Chat, paging and tickets

| Type | Sends | Can it answer? |
|---|---|---|
| **Slack**, **Microsoft Teams** | One message per alert: what happened, why it matters, what to do | Approve or deny with buttons |
| **Google Chat**, **email** | The same message | No |
| **PagerDuty**, **Opsgenie** | One page per incident, from Critical by default | Acknowledge and resolve, both ways |
| **Jira**, **ServiceNow** | One ticket per incident | Closing the ticket acknowledges the alerts; acknowledging the last alert resolves the ticket |

1. Open **Notifications**, choose the type, adjust the template and select **Save**.
2. Select **Test**, then **Send test alert**.
3. For buttons and ticket updates, copy the **Callback URL to register at the provider** into the provider's settings. The provider calls the fleet server, which passes the message on to the device. Treat the address like a password.
4. List who may decide from chat in `notify.chat_approvers`. Until you do, nobody can. On managed devices only **Low** requests can be approved from chat.
5. Use **Routing rules** to choose which severity, rule, agent or time of day goes where, and **quiet hours** to hold back everything below High.

If a channel stops working, CortexTrace marks it as broken, raises an alert and falls back to email when an email channel exists.

## Identity signals

Connect **Okta**, **Entra ID** or **Google Workspace** under **Identity > Providers** (read-only by default). CortexTrace then knows the person behind a session, their groups and their manager, and can:

- apply a policy to a group: `group:contractors`;
- flag a **personal AI account in a company repository** (set `accounts.company_domains` and `accounts.company_repo_patterns`);
- connect a risky sign-in with what an agent did next, for example an impossible journey followed by a cloud key request within the hour;
- raise the risk of everything an agent does while its person is marked as high risk.

## Device management

Connect **Intune**, **Jamf** or **Kandji** under **Connectors > MDM** to read devices and their compliance.

**Connectors > Deploy** creates the installation package: enter the server address, the certificate fingerprint (only when the server uses its own certificate) and the mode. You receive a Windows script, a macOS configuration profile and a Linux script. They check the installer's fingerprint before they run it, install silently, and enrol the device with the token you put in.

Settings delivered by device management are locked on the device, like those from the fleet server.

## Mail and document labels

- **Microsoft 365** and **Gmail** connectors let CortexTrace notice when an agent reads mail and then talks to an unknown destination. Only a fingerprint of the subject and the sender's domain are stored.
- **Microsoft Purview** labels in Office and PDF files are read from the file's properties, never its content. A session that read a document labelled for restricted use is stopped from sending data to a public AI service. List your approved internal AI hosts in `labels.internal_llm_hosts`.

## Bring your own rules and your own agents

**Sigma.** Under **Rules and coverage**, import Sigma rules as they are. Anything CortexTrace cannot evaluate safely is refused with a reason; rules with unknown fields wait for you to map them. Your imported rules and the 39 built-in ones appear on the ATT&CK and ATLAS coverage map.

![Coverage map: 45 of 57 tracked attack techniques have an active rule](images/coverage.png)

**OpenTelemetry.** Point any agent framework that follows the GenAI conventions at `http://127.0.0.1:4318` (HTTP, JSON).

**Python and TypeScript SDKs** let your own agent ask the gate before it acts. They are in `sdk/python` and `sdk/typescript` and have no dependencies. Install them from the folder; they are not on PyPI or npm.

```
from cortextrace import Cortextrace, ActionDenied

with Cortextrace("invoice-agent") as ct:
    try:
        ct.guard({"kind": "command", "target": "rm -rf ./build"})   # returns only when allowed
    except ActionDenied as e:
        print("blocked:", e.reason)
```

Examples for LangGraph, LlamaIndex, CrewAI, AutoGen, the OpenAI Agents SDK, the Vercel AI SDK and MCP are in the `examples` folders. If CortexTrace is not running, risky actions are refused and reading files still works.

## Which of these were tested against the real service?

Honest answers matter when you plan a rollout.

| Tested with the real product | Tested with a faithful stand-in | Try it in your own tenant first |
|---|---|---|
| Postgres 16, ClickHouse, Keycloak, HashiCorp Vault, Kubernetes (kind), Docker Compose | AWS STS and Secrets Manager (LocalStack); Splunk, Elastic and Jira receivers; SAML and SCIM providers; KMS | Okta, Entra ID, Google Workspace, Intune, Jamf, Kandji, Purview, Microsoft Sentinel, Slack, Teams, PagerDuty, Opsgenie, ServiceNow, Azure Key Vault, Google Secret Manager, 1Password |
