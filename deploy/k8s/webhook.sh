#!/usr/bin/env bash
# Installs (or updates) the admission webhook with a certificate of its own. Needs kubectl and openssl.
#   IMAGE=registry.example.com/cortextrace/engine@sha256:... deploy/k8s/webhook.sh [block-list.json]
# The certificate lives one year: run this again to renew it. With cert-manager, apply webhook.yaml yourself instead.
set -euo pipefail
: "${IMAGE:?set IMAGE to the engine image you built from deploy/docker/Dockerfile}"
here=$(cd "$(dirname "$0")" && pwd)
list=${1:-}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir" # relative names only: openssl and kubectl may be Windows programs
host=cortextrace-admission.cortextrace.svc
printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=%s\n[ext]\nsubjectAltName=DNS:%s\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n' "$host" "$host" > req.cnf
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -config req.cnf -extensions ext -keyout tls.key -out tls.crt 2>/dev/null
if [ -n "$list" ]; then cp "$OLDPWD/$list" list.json 2>/dev/null || cp "$list" list.json; else echo '{ "blocked_images": [], "blocked_mcp": [] }' > list.json; fi
kubectl create namespace cortextrace --dry-run=client -o yaml | kubectl apply -f -
kubectl -n cortextrace create secret tls cortextrace-admission-tls --cert=tls.crt --key=tls.key --dry-run=client -o yaml | kubectl apply -f -
# without a file an existing block list is kept
if [ -n "$list" ] || ! kubectl -n cortextrace get configmap cortextrace-admission >/dev/null 2>&1; then
  kubectl -n cortextrace create configmap cortextrace-admission --from-file=block-list.json=list.json --dry-run=client -o yaml | kubectl apply -f -
fi
ca=$(base64 < tls.crt | tr -d '\n')
sed -e "s|CA_BUNDLE|$ca|" -e "s|registry.example.com/cortextrace/engine:2.0.0|$IMAGE|" "$here/webhook.yaml" | kubectl apply -f -
kubectl -n cortextrace rollout restart deployment/cortextrace-admission
kubectl -n cortextrace rollout status deployment/cortextrace-admission --timeout=180s
