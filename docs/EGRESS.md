# Egress control (item 15)

A loopback HTTP proxy (`src/egress/`) decides where each agent may connect.

## Using it

```bash
cortextrace run --agent claude-code -- claude
```

`cortextrace run` opens a proxy session with the engine. It then starts the command with `HTTPS_PROXY` / `HTTP_PROXY` pointing at `127.0.0.1:<egress.port>` (47633 by default), carrying a per-session credential, plus `NO_PROXY=localhost,127.0.0.1,::1` and `NODE_USE_ENV_PROXY=1`. The credential is how each connection is attributed to its session and agent, and it is revoked when the session ends or is killed.

Agents that ignore proxy settings are not covered until the privileged sensor (M8) can enforce at the network layer.

## Decisions

- HTTPS goes through `CONNECT` and is decided on the requested host (what the client puts in SNI). There is **no TLS interception**, so certificate-pinning agents keep working. (Opt-in interception for outbound redaction comes in M2b.)
- Plain `http://` requests are decided on their absolute URL and forwarded.
- **Learning** (`egress.mode: learn`, the default): everything is allowed except explicit deny rules, and each destination is recorded per agent. The learning clock starts with the first proxied session. After `egress.learn_days` (7), Egress Control prompts you to enforce.
- **Enforce**: only destinations matching an allow rule for the agent (or `*`) pass. Deny rules always win.
  - Rules cover exact hosts, `*.domain` wildcards, CIDR ranges and ports.
  - **DNS-aware**: when an allowed host is resolved, its IPs are remembered, so a raw-IP connection to that host still matches.
- DNS-over-HTTPS resolvers (`dns.google`, `cloudflare-dns.com`, `1.1.1.1`, …) raise a MEDIUM alert, and are blocked in enforce mode while `egress.block_doh` is on.
- Gate policies on `network` actions also apply, and deny wins. A proxied connection is never held: an `ask` becomes a block.
- The proxy refuses to forward to Cortextrace's own ports (API, OTLP, proxy).

## When something is blocked

The client gets `403 Blocked by Cortextrace: <reason>`, an `egress_blocked` event is recorded, and Egress Control lists the connection with **Request access**. That opens an approval; approving it adds an allow rule for that agent (source `approval`).

## Switching to enforce

Egress Control shows the learned destinations and the agent's template (API hosts, package registries, GitHub). **Switch to Enforce** turns the selected ones into allow rules and starts enforcing. This is audited.

## Changing rules

Adding an allow rule or removing a deny rule widens what agents can reach: it needs the admin role and a reason, and is audited (`protection`). Switching back from enforce to learn is also a weakening change.
