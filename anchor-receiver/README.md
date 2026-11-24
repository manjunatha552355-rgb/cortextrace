# Cortextrace anchor receiver

Stores signed checkpoints ("anchors") of each device's audit-chain head off the device, so that someone with access to the device's user account cannot rewrite or truncate the Cortextrace audit log without detection.

- `POST /v1/anchors` — `{device_id, seq, head_hash, ts}`, authenticated with a per-device bearer token (only its SHA-256 is stored). Rejects any `seq` lower than the last stored one (rollback protection). Re-sending the current head is idempotent.
- Each anchor is signed with an AWS KMS asymmetric key (`ECC_NIST_P256`, `ECDSA_SHA_256`). The private key never leaves KMS.
- Signed anchors go to S3 with **Object Lock in COMPLIANCE mode**. Nobody, the root account included, can delete or shorten them before retention ends.
- `GET /v1/anchors/{device_id}?after_seq=&limit=` returns the signed anchors for verification (same device token).
- `GET /v1/keys` returns the current key and every key-rotation record. It is informational: endpoints trust only the SHA-256 fingerprint pinned at provisioning, and any key reached from it through rotation records signed by the previous key.
- mTLS-ready: set `custom_domain`, `certificate_arn` and `mtls_truststore_uri`, and API Gateway requires client certificates and disables the default endpoint (planned for M4 device certificates).

What it protects, and what it does not: anchors already stored remotely can't be changed. If the local chain is rewritten or truncated anywhere up to the last remote anchor, `cortextrace audit verify` reports CRITICAL. Entries written after the last anchor (at most `audit.anchor_interval_s`, 5 minutes by default) are not yet covered. An attacker who steals the device token can add *new* anchors, but cannot replace old ones.

## Layout

| Path | What |
|---|---|
| `src/core.ts` | Request handling, validation, auth, rollback protection, signing (storage and signer injected) |
| `src/aws.ts` | S3 store (Object Lock, conditional writes) and KMS signer |
| `src/handler.ts` | Lambda entry point (API Gateway HTTP API, payload v2) |
| `src/memory.ts`, `src/local.ts` | In-memory store, local key, local HTTP server for development and tests |
| `scripts/provision.ts` | Enrol or revoke a device (writes `devices/<id>.json` with the token hash); prints the key fingerprint to pin |
| `scripts/rotate-key.ts` | Rotate the signing key: writes a rotation record signed by the old key |
| `infra/` | Terraform: S3 + Object Lock, KMS key, Lambda, API Gateway, IAM, CloudWatch |
| `test/` | Unit tests (in memory) and a LocalStack test |

## Local development and tests

```sh
cd anchor-receiver
npm install
npm test                       # unit tests; the LocalStack test is skipped unless LocalStack is running
docker run --rm -p 4566:4566 localstack/localstack
npm test                       # now also runs the LocalStack test (S3 Object Lock + KMS ECC_NIST_P256)
npm run local:memory           # receiver on http://127.0.0.1:8787 with a throwaway key; prints a device token file
```

The endpoint-side integration test (local chain tampering detected against remote anchors) lives in the main repo: `tests/remote-anchor.test.ts`.

## Deploy to AWS (step by step)

Prerequisites: Terraform >= 1.6, Node 24, AWS credentials for an account where you may create S3, KMS, Lambda, API Gateway, IAM and CloudWatch resources.

1. **Build the Lambda bundle**
   ```sh
   cd anchor-receiver
   npm ci
   npm test
   npm run build                # writes dist/handler.mjs (the AWS SDK is bundled and pinned by package-lock.json)
   ```
2. **Choose settings.** For the first deployment use test mode:
   ```sh
   cd infra
   cat > test.tfvars <<'EOF'
   region    = "ap-south-1"
   test_mode = true             # Object Lock retention 1 day, cleanup possible afterwards
   EOF
   ```
   For production, set `test_mode = false` and `retention_days` (default 2555, which is 7 years, matching `audit.retention_years`).
   **Object Lock in COMPLIANCE mode can't be undone. Anchors written by a production deployment stay, and are billed, for the full retention period.**
3. **Deploy**
   ```sh
   terraform init
   terraform validate
   terraform plan  -var-file=test.tfvars -out=plan.out
   terraform apply plan.out
   terraform output             # api_url, bucket, kms_key_arn, provision_command
   ```
   If `nodejs24.x` isn't offered in your region yet, add `lambda_runtime = "nodejs22.x"` (the bundle targets Node 22+).
4. **Enrol a device.** Use the device's own random id. On the device, run `node src/cli.ts device-id` (from the Cortextrace repo), or read it in Settings › Security. Then, with admin credentials:
   ```sh
   cd ..
   node scripts/provision.ts --bucket "$(terraform -chdir=infra output -raw bucket)" \
     --key "$(terraform -chdir=infra output -raw kms_key_arn)" --url "$(terraform -chdir=infra output -raw api_url)" \
     --device <device id> --out ~/.cortextrace-anchor-token.json
   chmod 600 ~/.cortextrace-anchor-token.json   # Cortextrace refuses token files readable by other users
   ```
   The script reads the signing key's fingerprint from KMS on your side and prints the config snippet below. The endpoint pins that fingerprint and never fetches a key and trusts it.
5. **Point Cortextrace at it.** In Settings › Security set the token file and the key fingerprint first, then the URL (a URL without both is refused). Or add the printed snippet to `config.json` in the Cortextrace data directory:
   ```json
   "audit": {
     "remote_anchor_token_file": "/home/me/.cortextrace-anchor-token.json",
     "remote_anchor_key_sha256": "<64 hex characters printed by provision.ts>",
     "remote_anchor_url": "<api_url>"
   }
   ```
   Restart Cortextrace. Anchors are written every `audit.anchor_interval_s` (300 s) when the audit log has changed, and sent right away. While offline they queue in the local database and are retried every minute.
6. **Check**
   ```sh
   curl -s "<api_url>/v1/health"
   node src/cli.ts audit verify            # from the main repo: VERIFIED, with "remote: N signed anchors"
   ```

### Smoke test against the deployed API

```sh
URL=$(terraform -chdir=infra output -raw api_url)
node scripts/provision.ts --bucket "$(terraform -chdir=infra output -raw bucket)" --key "$(terraform -chdir=infra output -raw kms_key_arn)" --device "smoke-$(node -p 'crypto.randomUUID()')" --out /tmp/smoke-token.json
DEV=$(node -p "require('/tmp/smoke-token.json').device_id")
TOKEN=$(node -p "require('/tmp/smoke-token.json').token")
H=$(printf 'a%.0s' {1..64})
curl -s -X POST "$URL/v1/anchors" -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d "{\"device_id\":\"$DEV\",\"seq\":1,\"head_hash\":\"$H\",\"ts\":$(date +%s000)}"   # 201
curl -s -X POST "$URL/v1/anchors" -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d "{\"device_id\":\"$DEV\",\"seq\":1,\"head_hash\":\"$(printf 'b%.0s' {1..64})\",\"ts\":0}"  # 409 conflict
curl -s "$URL/v1/anchors/$DEV" -H "authorization: Bearer $TOKEN"
```

Provision a throwaway device id for smoke tests (any UUID). Never smoke-test with a real device id: the receiver would then refuse that device's real anchors with lower sequence numbers. Its anchors are locked for the retention period like any other.

### Revoke a device

```sh
node scripts/provision.ts --bucket <bucket> --device <device id> --revoke
```

### Rotate the signing key

Endpoints keep the fingerprint they pinned at provisioning. They accept a new key only through a rotation record signed by a key they already trust, so a rotation never needs touching the devices.

1. Create the new key: `aws kms create-key --key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY --description "Cortextrace anchor signing key 2"`.
2. Write the signed rotation record (it is Object-Locked like the anchors):
   ```sh
   node scripts/rotate-key.ts --bucket <bucket> --old-key <current kms_key_arn> --new-key <new key arn>
   ```
3. Switch the Lambda to the new key: `signing_key_arn = "<new key arn>"` in your tfvars, then `terraform apply`. The IAM role is narrowed to the new key.
4. **Keep the old key.** Anchors signed before the rotation stay verifiable only with it. Do not schedule it for deletion while those anchors are inside their retention period.

If the old key is lost before rotating, devices must be re-provisioned with the new fingerprint (a deliberate, audited config change on each device).

## Teardown

Test mode (`test_mode = true`):

1. Remove `audit.remote_anchor_*` from the Cortextrace config, so the endpoint stops sending.
2. Wait until the 1-day Object Lock retention of the last anchor has passed (check with `aws s3api get-object-retention`).
3. `terraform -chdir=infra destroy -var-file=test.tfvars`. `force_destroy` removes every object version. If destroy reports locked objects, retention hasn't expired yet; wait and run it again.
4. The KMS key is scheduled for deletion (7-day window). It stops being billed once deletion is scheduled.

Production: anchors can't be deleted before their retention ends; that is the point of COMPLIANCE mode. You can stop new writes (remove the device configs, `terraform destroy` everything except the bucket by removing it from state with `terraform state rm aws_s3_bucket.anchors ...`), but the bucket and its locked objects remain and are billed until retention expires. Keep the KMS key until you no longer need to verify old anchors; its public key is also in the Terraform output, so save it.

## Estimated monthly cost

These are estimates from AWS list prices (late 2026). Check them against the AWS Pricing Calculator for `ap-south-1` before relying on them. The main cost driver is the number of anchors. A device sends at most one anchor per `anchor_interval_s` (5 minutes), and only when its audit log changed: at most 8,640 per device per month, usually far fewer.

| Item | Unit price (approx.) | 1 device, worst case | 10 devices, worst case |
|---|---|---|---|
| KMS asymmetric key | $1.00 / key-month | $1.00 | $1.00 |
| KMS `Sign` (ECC) | ~$0.15 / 10,000 | $0.13 | $1.30 |
| S3 PUT (anchor + head) | ~$0.005 / 1,000 | $0.09 | $0.86 |
| S3 GET, storage (~0.6 KB per anchor) | negligible | < $0.01 | < $0.05 |
| API Gateway HTTP API | ~$1.00 / million | < $0.01 | $0.09 |
| Lambda (arm64, 256 MB, ~100 ms) | free tier covers this | $0.00 | < $0.10 |
| CloudWatch Logs | ~$0.50–0.70 / GB ingested | < $0.01 | ~$0.02 |
| **Total** | | **≈ $1.25** | **≈ $3.40** |

A weekend test deployment in test mode costs well under $1 (the KMS key is billed pro rata). Storage builds up over the retention period: 10 devices at the worst case add about 50 MB per month, which costs cents even after 7 years.

## Security notes

- Lambda IAM role: read `devices/*`, `anchors/*` and `heads/*`; write `anchors/*` (with retention) and `heads/*`; list `anchors/*`; `kms:Sign` and `kms:GetPublicKey` on the one key. No delete permission anywhere, and the bucket policy denies deleting anchors to everyone.
- HTTPS only (API Gateway); the bucket policy also denies non-TLS access. API Gateway's default endpoint negotiates TLS 1.2 or newer; TLS 1.3-only needs a custom domain policy (see `docs/V2_OPEN_QUESTIONS.md`).
- Access logs record request id, source IP, route, status and latency. They never record headers or bodies.
- Account-wide throttling (`throttle_rate_limit`, `throttle_burst_limit`) caps cost and abuse.
