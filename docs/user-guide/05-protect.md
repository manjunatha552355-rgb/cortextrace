# 5. Protect secrets, network and supply chain

[Guide home](README.md) · Previous: [4. Control actions before they run](04-control-actions.md) · Next: [6. Govern and prove compliance](06-govern.md)

AI agents are only as safe as the credentials they hold, the places they can reach and the tools they load. This chapter covers the controls for each.

## Secrets: short-lived credentials instead of long-lived keys

**The problem.** Agents usually inherit long-lived API keys from environment variables and configuration files. A single prompt injection can send them anywhere.

**What CortexTrace does.**

1. **Finds exposed keys.** Every six hours, and when you select **Scan now** on the **Secrets** page, CortexTrace looks for long-lived keys in your environment and in known agent configuration files: AWS, GitHub, Anthropic, OpenAI, Google, Slack and Stripe keys, and private keys. It records where each one is and a fingerprint, never the value, and raises a Medium detection.
2. **Hands out credentials on request, for minutes.** An admin connects a vault (**Secrets > Vaults**) and adds a *reference*: which secret, which agents may ask for it, why, and for how long. The agent asks for the reference when it needs it; the request passes the gate (High severity by default, so it is held for approval in *Ask on risky* and *Enforce* modes); and the value goes only into that agent process's environment.
3. **Watches where it goes.** A secret handed out is redacted from outbound traffic and tracked, so a later transfer to an unknown destination is scored as possible exfiltration.

Supported vaults: HashiCorp Vault, AWS Secrets Manager and STS, Azure Key Vault, Google Secret Manager, 1Password and your operating system's keychain. CortexTrace stores references and fingerprints only; it never writes a secret value to disk, logs or its database.

[Chapter 12](12-connect-your-tools.md#vaults-give-agents-keys-that-expire) sets up each vault step by step.

![Two secret references: a short-lived AWS role and a token from HashiCorp Vault](images/secrets.png)

Start an agent with a brokered secret from the [command line](11-kubernetes-ci.md#install-the-command-line):

```
cortextrace run --agent claude-code --secret GITHUB_TOKEN=ref:gh-ci --ttl 600 -- npm publish
```

The lease ends when its time is up, when the session ends or is killed, or when you select **Revoke now**. What the vault's database and AWS engines create on demand is revoked at the vault. AWS STS credentials cannot be revoked by anyone and expire by themselves. Stored values stay valid at the vault. The last two are marked *Lease only, not revocable*.

## Egress control: where agents may connect

![Egress control with allow and deny rules and the destinations learned for an agent](images/egress.png)

Start an agent through CortexTrace's local proxy and decide which destinations it may reach:

```
cortextrace run --agent claude-code -- claude
```

1. **Learn** (the default). Everything is allowed except your deny rules, and CortexTrace records each destination per agent. After seven days, **Egress control** suggests switching to enforce.
2. **Enforce.** Select **Switch to Enforce**: the destinations you keep become allow rules, and anything else is blocked with a clear message to the agent.
3. **Request access.** A blocked connection appears in **Egress control** with **Request access**. Approving it adds an allow rule for that agent.

Rules can name exact hosts, `*.domain` wildcards, IP ranges and ports. HTTPS traffic is decided on the requested host name and is **not decrypted**. Connections to public DNS-over-HTTPS resolvers raise an alert, because they can hide where an agent is really going. Widening the rules needs the admin role and a reason, and is audited.

> Agents that ignore proxy settings are not covered by egress control until the privileged endpoint sensor is turned on.

## Supply chain: MCP servers, packages and untrusted content

| Page | What it protects against |
|---|---|
| **MCP and tools** | MCP servers you did not expect, and servers whose tool descriptions change after you approved them. CortexTrace keeps a manifest of each server's tools; a change is shown as a diff for you to approve or block. |
| **Packages** | Risky packages that agents install (npm, PyPI, Cargo, Go, RubyGems, Homebrew): names that imitate popular packages, known vulnerabilities from the public OSV database, unpinned versions and lockfile changes. Checks work offline from a local cache. |
| **Classification** | Labels projects and paths by sensitivity from file names, repository remotes and marker files (never file contents), so policies can treat confidential work more strictly. |
| **AI providers** | Which AI model endpoints agents call, including unapproved "shadow AI" services. |
| **Threat intel** | Matches agent activity against indicator feeds you load (signed feeds are verified). |

**Prompt injection.** Tool results and web content that agents read are scanned for injected instructions. A detection links the untrusted content to the actions it caused, which you see as the first steps of the [attack chain](03-investigate-incidents.md#attack-chain).

**MCP proxy.** With your consent, CortexTrace can route an MCP server through its own proxy (it backs up the agent's configuration first). Every tool call then passes the gate, and tool results are scanned before the agent sees them.

## Safety nets

Control actions on these pages (deploying canaries, changing budgets, resuming a paused agent) need the admin role and a reason, and are audited.

| Page | What it does |
|---|---|
| **Canaries** | Deploys decoy keys and decoy files that no real work touches. If an agent reads one, you get a **Critical** alert: a near-certain sign of an agent doing something it should not. Decoys hold no real permissions or data, and only fingerprints are stored. |
| **Sandbox** | Runs a command in an isolated environment with a cleaned set of environment variables, so you can try something an agent proposes before it touches your real project. It is a safety layer, not a guarantee. |
| **Usage and cost** | Tracks tokens and cost per agent, sets budgets and pauses a runaway loop that keeps calling a model. |
| **Normal behaviour** | Learns each agent's usual activity and flags unusual activity, for example a sudden burst of file deletions. |
| **Sensitive sites** | Detects agents driving a web browser and flags visits to sites you mark as sensitive, such as banking or admin consoles. |
