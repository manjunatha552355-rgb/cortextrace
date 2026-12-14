# 9. Set up the fleet server

[Guide home](README.md) · Previous: [8. Troubleshooting, FAQ and glossary](08-troubleshooting.md) · Next: [10. Run your fleet from the web console](10-web-console.md)

On its own, CortexTrace protects one computer. The **fleet server** brings many computers, build servers and Kubernetes nodes together: one console, one set of policies, one audit trail. You host it yourself; CortexTrace runs no cloud service and receives none of your data.

The examples in this and the next three chapters follow one fictional company, **Acme**, with nine devices and eight people. All names, addresses and records are made up.

## How the parts fit together

![Devices, clusters and CI jobs connect to your fleet server; each device reaches your vault, SIEM and chat directly](images/architecture.svg)

| Part | What it does | Where it runs |
|---|---|---|
| **Engine** | Watches agents, decides at the gate, keeps the local history and audit chain. | On every device: inside the desktop app, or without a screen on servers and in containers. |
| **Fleet server** | Enrols devices, signs and distributes policy, collects events, groups incidents, serves the web console. | Your server, as a container. |
| **Postgres 16** | Holds everything the server knows. Every table is separated by tenant inside the database itself. | Next to the server, or a database you already run. |
| **Identity provider** | Signs people in: Keycloak, Okta, Entra ID, Google Workspace or any OpenID Connect or SAML 2.0 provider. | Yours. |
| **Vault** | Holds the real credentials. CortexTrace hands out short-lived ones. | Yours. See [chapter 12](12-connect-your-tools.md). |

**What travels.** Devices send events (the same metadata you see in the desktop app, with secrets redacted), held actions and their signed audit log. The server sends signed policy bundles, approval answers and commands. Neither side ever sends file contents.

**If the server is unreachable**, devices keep working: the last signed policy stays in force, events wait in a local queue and are sent later without duplicates.

## Before you start

- A Linux server with Docker and Docker Compose v2. The Compose setup is meant for up to about 2,000 devices. For Kubernetes, see [chapter 11](11-kubernetes-ci.md).
- A DNS name that devices and browsers can reach, for example `fleet.acme.example`, and TCP port 8443 open to them.
- The source of the release you want to run. No container image is published, so you build your own:

```
git clone --branch v2.0.0-beta.3 https://github.com/manjunatha552355-rgb/cortextrace.git
cd cortextrace
```

> Do not pull an image or an npm package named `cortextrace` from a public registry. This project publishes neither, so anything under that name comes from someone else.

## Step 1: Create the secrets

```
cp -r deploy/secrets.example deploy/secrets
openssl rand -base64 32 > deploy/secrets/server_kek
openssl rand -base64 36 | tr -d '/+=\n' > deploy/secrets/postgres_password
echo "postgres://ct_owner:$(cat deploy/secrets/postgres_password)@db:5432/cortextrace" > deploy/secrets/postgres_url
sudo chown 10001 deploy/secrets/server_kek deploy/secrets/postgres_url
sudo chmod 0400 deploy/secrets/server_kek deploy/secrets/postgres_url
```

> **Back up `server_kek` somewhere else.** It is the key that seals the server's certificate authority and every tenant key. If you lose it, you lose the fleet: every device has to be enrolled again.

## Step 2: Write the configuration

`cp deploy/config.example.yaml deploy/config.yaml`, then edit it. It holds no secrets.

```
public_url: https://fleet.acme.example:8443
hostnames: [fleet.acme.example]
data_dir: /data
storage:
  object_store: { type: file, path: /data/blobs }
tenancy: { mode: single }
bootstrap: { tenant_name: Acme, owner_email: priya.sharma@acme.example }
```

`owner_email` is the first person who can sign in. Use the address your identity provider knows.

## Step 3: Start it

```
docker compose -f deploy/docker-compose.yml up -d
docker compose -f deploy/docker-compose.yml logs server
```

Compose starts the server and Postgres 16. There are no default passwords: it refuses to start while a secret is missing. The containers run without root rights on a read-only file system, and the database is on a private network that publishes no port.

On the first start the log shows an administrator **API key** (`ctk_…`) once. It works for 24 hours and is meant for scripts during setup; people sign in through your identity provider.

## Step 4: Trust the certificate

The server speaks TLS 1.3 only.

| You have | Do this |
|---|---|
| A certificate from a public or company CA | Set `tls: { cert_file: …, key_file: … }` in `config.yaml` and mount both files. Nothing needs to be trusted on the devices. |
| No certificate | The server makes its own CA and renews its certificate by itself. Devices check the CA's fingerprint, which is part of the install command. Browsers show a warning until you trust the root: `docker compose -f deploy/docker-compose.yml cp server:/data/ca/root.crt .` |

Do not put a proxy that terminates TLS in front of the server: devices identify themselves with client certificates. Use a load balancer that passes TLS through.

## Step 5: Connect your identity provider

### Keycloak, step by step

1. In your realm, create a client: **Client type** OpenID Connect, **Client ID** `cortextrace-console`, **Standard flow** on, every other flow off.
2. Under **Valid redirect URIs** enter exactly `https://fleet.acme.example:8443/v2/auth/oidc/callback`.
3. Under **Advanced**, set **Proof Key for Code Exchange Code Challenge Method** to `S256`.
4. Add a mapper of type **Group Membership** with the token claim name `groups` and **Full group path** off.
5. Create the groups you want to use, for example `sec-admins` and `sec-analysts`, and add people. Their email address must be marked as verified.
6. In `config.yaml`, add the block below and restart the server.

```
oidc:
  issuer: https://sso.acme.example/realms/acme
  client_id: cortextrace-console
  group_roles: { sec-admins: admin, sec-analysts: analyst }
```

If you made the client confidential (**Client authentication** on), add `client_secret_env: CT_OIDC_SECRET` and put the secret in `deploy/secrets/server.env`, one `NAME=value` per line. Never write it into `config.yaml`.

Open `https://fleet.acme.example:8443/console/` and select **Sign in with OIDC**.

![The console's sign-in page with OIDC and SAML buttons](images/signin.png)

![The Keycloak sign-in page the console sends you to](images/keycloak.png)

CortexTrace uses the authorization code flow with PKCE and checks the state, the nonce, the issuer and the token signature. It never sees the password.

### Okta, Entra ID, Google Workspace and others

The same five values are needed everywhere: issuer, client ID, client secret if the client is confidential, the redirect address above, and a claim that lists the person's groups (`groups_claim`, default `groups`).

For **SAML 2.0**, configure `saml:` with the provider's entity ID, sign-in URL and signing certificate, and register `https://fleet.acme.example:8443/v2/auth/saml/acs` as the assertion consumer address. Assertions must be signed, and only sign-ins started from the console are accepted.

## Step 6: Add your people

Signing in is not enough: a person also needs an account and a role. There are two ways to add people.

- **By hand.** **Users and roles > New role binding**: enter `user:mei.tanaka@acme.example`, choose a role, select **Create**. An address the server does not know yet gets an account; it is tied to the person's identity at their first sign-in.
- **From your identity provider (SCIM 2.0).** An owner creates a key under **Users and roles > API keys** with the scope `admin`. In the identity provider, enter `https://fleet.acme.example:8443/scim/v2` as the base address and the key as the bearer token. Users and groups then follow your directory, and disabling a person there ends their console sessions at once.

Roles go to people or to groups: `group:sec-admins`. The groups in `group_roles` are bound for you. Roles are explained in [chapter 10](10-web-console.md#roles-who-may-do-what).

## Step 7: Enrol devices

1. In the console, open **Enrolment tokens > New enrolment token**.
2. Choose the kind of device: **Managed computer**, **Work profile on a personal computer** or **Server without a screen**. Set how many devices may use the token, for how many hours, and optional tags such as `engineering`.
3. Copy the command for the device's operating system. The token is shown **once**; the server keeps only a fingerprint of it.

![A new enrolment token with one install command for each operating system](images/enrolment.png)

4. Run the command on the device. CortexTrace shows the server's name and asks **Connect this computer?**
5. The device appears under **Devices**, usually within seconds.

What happens underneath: the device makes its own key pair, the server signs a certificate valid for 30 days, and from then on both sides prove who they are on every connection. The certificate renews itself. The token is never stored.

**For many computers**, use your device management tool. Intune, Jamf and Kandji templates are under **Connectors > Deploy** in the desktop app; see [chapter 12](12-connect-your-tools.md#device-management).

**Servers without a screen** run the engine from source: `cortextrace engine --enrol --server https://fleet.acme.example:8443 --token <token> --ca-sha256 <fingerprint>`. [Install the command line](11-kubernetes-ci.md#install-the-command-line) first.

## Go further

| Need | Setting |
|---|---|
| **Large volumes of events** | Keep events in ClickHouse and the rest in Postgres: `storage: { events: clickhouse, clickhouse_url: https://…, clickhouse_database: cortextrace }`. Credentials: `CORTEXTRACE_CLICKHOUSE_USER` and `CORTEXTRACE_CLICKHOUSE_PASSWORD` in `server.env`. |
| **Signing keys outside the server** | `signing: { provider: aws_kms, … }` uses an Ed25519 key in AWS KMS; `provider: command` calls your own HSM tool. The private key is then never stored by CortexTrace. Rotate the tenant key to move an existing tenant. |
| **Several companies or business units** | `tenancy: { mode: multi }`. Owners create tenants and switch between them in the console. Data is separated in the database, each tenant has its own keys, and an ID from another tenant is answered with "not found". |
| **Identity provider down** | `break_glass: { enabled: true, … }` keeps one emergency account that needs a hardware security key and a recovery secret. Every use raises a Critical alert. |
| **How long events are kept** | `retention: { events_days: 90, archive_events: true, archive_days: 365 }`. Expired events are archived, encrypted, then deleted. A legal hold always wins. |
| **Response times** | `incidents: { window_min: 30, sla_minutes: { CRITICAL: 15, HIGH: 60, MEDIUM: 240 } }` |
| **Vulnerability data** | `vulnerability_feeds:` pulls CISA KEV, NVD, OSV and EPSS. All off by default, so nothing leaves an isolated network. |
| **Air-gapped network** | Nothing to change: the server makes no outbound connection you did not configure. Bring updates in as signed offline bundles ([chapter 13](13-feature-reference.md#command-line)). |

## Operate it

- **Health.** `https://<server>/healthz` says the process is alive; `/readyz` also checks the database and storage.
- **Upgrade.** Back up, check out the new tag, then run `docker compose -f deploy/docker-compose.yml up -d --build`. The server updates its database by itself; several server processes may start together.
- **Back up** the Postgres database, the `server-data` volume (certificate authority and archive) and, separately, `server_kek`. The server also backs up its audit chain and governance records every day and proves once a month that the latest backup restores.

## If something does not work

| You see | Cause and fix |
|---|---|
| *no account for this identity; ask an owner to add you* | The identity provider accepted the person, but they have no account here. Do step 6. |
| *the identity provider did not give a verified email* | Mark the address as verified in the identity provider, or send the `email` claim. |
| Signed in, but nearly every page says you have no access | The account has no role. Bind one, or check that the `groups` claim carries the group name without a leading `/`. |
| *sign-in expired or replayed; start again* | More than 10 minutes passed, or the page was reloaded. Open the console again. |
| A device cannot connect after enrolment | Something terminates TLS between the device and the server. Use pass-through. |
| A device is **quarantined** | The same certificate was used from two machines at once, usually a cloned virtual machine. Enrol the clone with its own token. |
| The server does not start: *set CORTEXTRACE_SERVER_KEK…* | The key file is missing or not readable for user 10001. Repeat step 1. |
