#!/usr/bin/env bash
# Kubernetes end to end (spec items 17 and 22): the Helm chart, the DaemonSet and the admission webhook on a throwaway cluster.
# Needs kubectl and helm pointed at that cluster with both images loaded (CI job `kubernetes`; locally: kind).
#   SERVER_IMAGE=repo:tag ENGINE_IMAGE=repo:tag NODE=<kind node container> scripts/k8s-e2e.sh
set -euo pipefail
: "${SERVER_IMAGE:?}" "${ENGINE_IMAGE:?}" "${NODE:?}"
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1 # Git Bash must not rewrite container paths
chart=deploy/helm/cortextrace
ok() { echo "ok    $*"; }
fail() { echo "FAIL  $*" >&2; kubectl get pods -A >&2; kubectl logs -l app.kubernetes.io/name=cortextrace --tail=40 >&2 || true; kubectl -n cortextrace logs -l app=cortextrace-engine --tail=40 >&2 || true; exit 1; }
retry() { local what=$1 n=$2; shift 2; for _ in $(seq 1 "$n"); do if "$@" >/dev/null 2>&1; then ok "$what"; return; fi; sleep 2; done; fail "$what"; }

# ---------- the chart refuses unsafe or incomplete settings ----------
set_all=(--set "image.repository=${SERVER_IMAGE%:*}" --set "image.tag=${SERVER_IMAGE##*:}" --set image.pullPolicy=Never --set serverSecretName=ct-server --set postgresSecretName=ct-pg
  --set server.publicUrl=https://ct-cortextrace.default.svc:8443 --set 'server.hostnames={ct-cortextrace.default.svc,localhost}')
helm lint "$chart" "${set_all[@]}" >/dev/null && ok "helm lint"
if helm template ct "$chart" >/dev/null 2>&1; then fail "the chart rendered without an image, secrets or a URL"; else ok "the chart refuses missing settings"; fi
if helm template ct "$chart" "${set_all[@]}" --set server.replicaCount=2 >/dev/null 2>&1; then fail "two pods on a ReadWriteOnce volume were accepted"; else ok "the chart refuses two pods on a ReadWriteOnce volume"; fi

# ---------- two server pods that start together on an empty database and an empty shared volume ----------
docker exec "$NODE" install -d -o 10001 -g 10001 /mnt/ct-shared
kubectl apply -f - >/dev/null <<'Y'
apiVersion: v1
kind: PersistentVolume
metadata: { name: ct-shared }
spec: { capacity: { storage: 10Gi }, accessModes: [ReadWriteMany], storageClassName: ct-shared, hostPath: { path: /mnt/ct-shared } }
Y
pw=$(openssl rand -hex 16)
kubectl create secret generic ct-pg --from-literal=postgres-password="$pw" >/dev/null
kubectl create secret generic ct-server --from-literal=kek="$(openssl rand -base64 32)" --from-literal=postgres-url="postgres://ct_owner:$pw@ct-db:5432/cortextrace" >/dev/null
helm install ct "$chart" "${set_all[@]}" --set server.replicaCount=2 --set server.persistence.accessMode=ReadWriteMany --set server.persistence.storageClassName=ct-shared --wait --timeout 5m >/dev/null
ok "helm install: server and Postgres ready"
pods=$(kubectl get pods -l app.kubernetes.io/name=cortextrace -o jsonpath='{.items[*].metadata.name}')
restarts=$(kubectl get pods -l app.kubernetes.io/name=cortextrace -o jsonpath='{.items[*].status.containerStatuses[0].restartCount}')
[ "$restarts" = "0 0" ] && ok "no restarts while the database was starting" || fail "restarts: $restarts"
key=$(for p in $pods; do kubectl logs "$p"; done | grep -oE 'ctk_[A-Za-z0-9_-]+' || true)
[ "$(echo "$key" | wc -w)" = 1 ] && ok "one first start, one admin key" || fail "admin keys shown: $(echo "$key" | wc -w)"
issuer() { kubectl exec "$1" -- node -e "const t=require('tls').connect({host:'127.0.0.1',port:8443,rejectUnauthorized:false},()=>{console.log(t.getPeerCertificate(true).issuerCertificate.fingerprint256);t.end()})"; }
cas=$(for p in $pods; do issuer "$p" || echo "no answer from $p"; done)
[ "$(echo "$cas" | wc -l) $(echo "$cas" | sort -u | wc -l)" = "2 1" ] && ok "both pods use the same device CA" || fail "the device CAs: $cas"

api() { # METHOD PATH [JSON], as the first administrator, from inside a server pod
  kubectl exec deploy/ct-cortextrace -- node -e "const[m,p,b,k]=process.argv.slice(1);const r=require('https').request({host:'127.0.0.1',port:8443,path:p,method:m,rejectUnauthorized:false,headers:{authorization:'Bearer '+k,...(b?{'content-type':'application/json','idempotency-key':require('crypto').randomUUID()}:{})}},x=>{let s='';x.on('data',c=>s+=c);x.on('end',()=>{console.log(s);process.exit(x.statusCode<300?0:1)})});r.end(b||undefined)" "$1" "$2" "${3:-}" "$key"
}

# ---------- one engine per node, enrolled through the ConfigMap and the Secret ----------
sed "s|registry.example.com/cortextrace/engine:2.0.0|$ENGINE_IMAGE|" deploy/k8s/daemonset.yaml | kubectl apply -f - >/dev/null
kubectl -n cortextrace rollout status daemonset/cortextrace-engine --timeout=180s >/dev/null; ok "the engine runs on the node without a fleet server"
made=$(api POST /v2/enrolment-tokens "{\"tags\":[\"k8s\"],\"mode\":\"managed\",\"max_uses\":1,\"expires_at\":$(( ($(date +%s) + 3600) * 1000 ))}")
token=$(echo "$made" | sed -E 's/.*"token":"([^"]+)".*/\1/')
sha=$(echo "$made" | grep -oE 'ca-sha256=[0-9a-f]{64}' | head -1 | cut -d= -f2)
kubectl -n cortextrace create configmap cortextrace-engine --dry-run=client -o yaml --from-literal=managed.json="{\"fleet\":{\"server_url\":\"https://ct-cortextrace.default.svc:8443\",\"ca_sha256\":\"$sha\",\"enrolment_token_file\":\"/etc/cortextrace/enrol/token\"}}" | kubectl apply -f - >/dev/null 2>&1
kubectl -n cortextrace create secret generic cortextrace-enrolment --from-literal=token="$token" >/dev/null
kubectl -n cortextrace rollout restart daemonset/cortextrace-engine >/dev/null
kubectl -n cortextrace rollout status daemonset/cortextrace-engine --timeout=180s >/dev/null
node_name=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')
enrolled() { api GET /v2/devices | grep -q "\"hostname\":\"$node_name\""; }
retry "the node is enrolled under its own name" 45 enrolled
kubectl -n cortextrace delete secret cortextrace-enrolment >/dev/null
before=$(api GET /v2/devices | grep -oE '"device_id":"[^"]+"' | sort -u)
kubectl -n cortextrace delete pod -l app=cortextrace-engine --wait >/dev/null
kubectl -n cortextrace rollout status daemonset/cortextrace-engine --timeout=180s >/dev/null
[ "$(api GET /v2/devices | grep -oE '"device_id":"[^"]+"' | sort -u)" = "$before" ] && ok "a replaced pod keeps the identity of its node" || fail "the device changed"

# ---------- the admission webhook ----------
list=$(mktemp); echo '{ "blocked_images": ["docker.io/evil/*"], "blocked_mcp": ["evil-mcp"] }' > "$list"
MSYS_NO_PATHCONV='' IMAGE=$ENGINE_IMAGE bash deploy/k8s/webhook.sh "$list" >/dev/null; rm -f "$list"; ok "webhook.sh installed the webhook"
kubectl create namespace strict >/dev/null; kubectl label namespace strict cortextrace/enforce=true >/dev/null
pod() { kubectl -n "$1" run "$2" --image="$3" --restart=Never --dry-run=server -o yaml "${@:4}"; }
labelled() { pod default agent "$ENGINE_IMAGE" --command -- claude --print | grep -q 'cortextrace/agent: claude-code'; }
retry "a pod that runs an agent is labelled" 15 labelled
if out=$(pod strict bad docker.io/evil/thing 2>&1); then fail "a blocked image was accepted"; else echo "$out" | grep -q 'is blocked by Cortextrace policy' && ok "a blocked image is refused where enforcement is on" || fail "$out"; fi
if pod strict mcp busybox --command -- run evil-mcp >/dev/null 2>&1; then fail "a blocked MCP server was accepted"; else ok "a blocked MCP server is refused"; fi
pod default bad docker.io/evil/thing >/dev/null && ok "the same image is accepted elsewhere"
pod strict fine busybox >/dev/null && ok "other pods are accepted where enforcement is on"
kubectl -n cortextrace scale deployment/cortextrace-admission --replicas=0 >/dev/null
kubectl -n cortextrace wait --for=delete pod -l app=cortextrace-admission --timeout=90s >/dev/null
if pod strict fine busybox >/dev/null 2>&1; then fail "enforcement was open while the webhook was down"; else ok "webhook down: refused where enforcement is on"; fi
pod default fine busybox >/dev/null && ok "webhook down: accepted elsewhere"
# by now the first backup and restore drill have run: they must fit in the memory limit
restarts=$(kubectl get pods -l app.kubernetes.io/name=cortextrace -o jsonpath='{.items[*].status.containerStatuses[0].restartCount}')
[ "$restarts" = "0 0" ] && ok "the server pods never restarted" || fail "restarts: $restarts"
echo "all Kubernetes checks passed"
