# 11. Kubernetes, CI and the command line

[Guide home](README.md) · Previous: [10. Run your fleet from the web console](10-web-console.md) · Next: [12. Connect your security tools](12-connect-your-tools.md)

Agents no longer run only on laptops. They review pull requests in CI and work inside clusters, often with more rights than any developer has. This chapter puts the same gate, the same policies and the same audit trail there.

## Install the command line

The desktop installers contain the app, not a terminal command. The `cortextrace` command runs from the source of the same release and needs **Node.js 24 or later**:

```
git clone --branch v2.0.0-beta.3 https://github.com/manjunatha552355-rgb/cortextrace.git
cd cortextrace
npm ci --ignore-scripts
npm install --global .
cortextrace --help
```

Keep the folder: the command points to it. It works together with the running desktop app, so a session you start with `cortextrace run` shows up there. To route MCP servers through CortexTrace from an installed app, also set the environment variable `CORTEXTRACE_CLI` to the full path of `src/cli.ts` in that folder and restart the app.

> Install from your own copy, as shown. The package named `cortextrace` on npm does not belong to this project.

Every command is listed in [chapter 13](13-feature-reference.md#command-line).

## The fleet server on Kubernetes

### 1. Build the two images

```
docker build -f deploy/Dockerfile.server -t registry.acme.example/cortextrace/server:2.0.0 .
docker build -f deploy/docker/Dockerfile -t registry.acme.example/cortextrace/engine:2.0.0 .
docker push registry.acme.example/cortextrace/server:2.0.0
docker push registry.acme.example/cortextrace/engine:2.0.0
```

### 2. Create the secrets

```
PW=$(openssl rand -hex 24)
kubectl create secret generic cortextrace-db --from-literal=postgres-password="$PW"
kubectl create secret generic cortextrace-server \
  --from-literal=kek="$(openssl rand -base64 32)" \
  --from-literal=postgres-url="postgres://ct_owner:$PW@fleet-db:5432/cortextrace"
```

Store a copy of `kek` outside the cluster. `fleet-db` is the release name plus `-db`; with your own Postgres 16, enter its address and set `postgres.external: true`.

### 3. Install the chart

```
# values.yaml
image: { repository: registry.acme.example/cortextrace/server, tag: "2.0.0" }
serverSecretName: cortextrace-server
postgresSecretName: cortextrace-db
server:
  publicUrl: https://fleet.acme.example:8443
  hostnames: [fleet.acme.example]
  envFromSecret: ""          # a Secret with CT_OIDC_SECRET and others, when config names them
  config:
    bootstrap: { tenant_name: Acme, owner_email: priya.sharma@acme.example }
    oidc: { issuer: https://sso.acme.example/realms/acme, client_id: cortextrace-console, group_roles: { sec-admins: admin } }
```

```
helm install fleet deploy/helm/cortextrace -f values.yaml --wait
kubectl logs -l app.kubernetes.io/name=cortextrace | grep ctk_      # the 24-hour setup key, shown once
```

The chart refuses to install with missing or unsafe settings and tells you which. Three points matter in practice:

- **Pass TLS through.** Use a TCP load balancer or an ingress in pass-through mode.
- **One replica by default.** Two or more need a volume every pod can write (`persistence.accessMode: ReadWriteMany`), because the device CA lives there.
- **Keep the volume.** Without it the CA is gone when the pod is replaced, and every device has to be enrolled again.

## An engine on every node

`deploy/k8s/daemonset.yaml` runs one engine per node. It sees the processes of the node, needs no service account token and runs without root rights.

```
sed 's|registry.example.com/cortextrace/engine:2.0.0|registry.acme.example/cortextrace/engine:2.0.0|' deploy/k8s/daemonset.yaml | kubectl apply -f -
```

To connect the nodes to the fleet, create an enrolment token with as many uses as you have nodes and the tag `kubernetes`, then:

```
kubectl -n cortextrace create configmap cortextrace-engine --dry-run=client -o yaml --from-literal=managed.json='{"fleet":{"server_url":"https://fleet.acme.example:8443","ca_sha256":"<fingerprint>","enrolment_token_file":"/etc/cortextrace/enrol/token"}}' | kubectl apply -f -
kubectl -n cortextrace create secret generic cortextrace-enrolment --from-literal=token=<token>
kubectl -n cortextrace rollout restart daemonset/cortextrace-engine
kubectl -n cortextrace delete secret cortextrace-enrolment     # when every node shows in the console
```

The nodes appear under their node names, for example `k8s-node-a`. A replaced pod keeps the identity of its node.

## Refuse risky workloads at the door

The **admission webhook** looks at every new pod before it starts.

```
# block-list.json
{ "blocked_images": ["docker.io/evil/*"], "blocked_mcp": ["evil-mcp"] }
```

```
IMAGE=registry.acme.example/cortextrace/engine:2.0.0 deploy/k8s/webhook.sh block-list.json
kubectl label namespace payments cortextrace/enforce=true
```

| Namespace | What happens |
|---|---|
| Any | Pods that run a known AI agent get the label `cortextrace/agent`, so you can find them. Nothing is refused. |
| Labelled `cortextrace/enforce=true` | A blocked image or MCP server is refused. If the webhook is down, pods are refused too: it fails closed, on purpose. |

Start with one namespace. The webhook's certificate lasts a year; run the script again to renew it.

### What this looks like when it works

The repository contains the test that installs all of the above on a fresh cluster. This is its real output:

```
ok    the chart refuses missing settings
ok    helm install: server and Postgres ready
ok    one first start, one admin key
ok    both pods use the same device CA
ok    the node is enrolled under its own name
ok    a replaced pod keeps the identity of its node
ok    a pod that runs an agent is labelled
ok    a blocked image is refused where enforcement is on
ok    a blocked MCP server is refused
ok    the same image is accepted elsewhere
ok    webhook down: refused where enforcement is on
ok    webhook down: accepted elsewhere
```

## Agents in CI jobs

`cortextrace ci` runs one command under a temporary engine: network access goes through the egress proxy, your policy file applies, and the job **fails with exit code 3** when the gate denied something. No long-lived key is stored in the CI system: the job proves its identity to the fleet server with the token its CI provider issues, and receives a credential that works for 15 minutes and can only send events.

**1. Allow your repositories** in the server's `config.yaml`. Anything not listed is refused.

```
ci:
  repos:
    - { provider: github, match: "acme/*" }
    - { provider: gitlab, match: "acme/payments" }
  gitlab_issuers: ["https://gitlab.acme.example"]
```

**2. Change the job.** GitHub Actions:

```
permissions: { id-token: write, contents: read }
steps:
  - uses: actions/checkout@v7
  - uses: manjunatha552355-rgb/cortextrace/deploy/ci/github-action@v2.0.0-beta.3
    with:
      run: claude -p "Review this change"
      server-url: https://fleet.acme.example:8443
      policy-file: policy/cortextrace.yaml
```

GitLab: copy `deploy/ci/gitlab-ci-template.yml` into your repository, then:

```
include: { local: cortextrace.gitlab-ci.yml }
review:
  extends: .cortextrace
  script: [ 'cortextrace ci -- claude -p "Review this change"' ]
```

**3. Look at the result.** The run appears in the console with the repository as its user. If the upload fails, the job says so but keeps its own result: an outage of the fleet server never breaks your builds.

## Servers and containers without a fleet

The engine also runs alone: `cortextrace engine --data-dir /var/lib/cortextrace`. It offers the same local API and OpenTelemetry receiver as the desktop app. In managed mode an administrator accepts the monitoring notice for the service account with `cortextrace consent accept --reason "…"`.
