output "api_url" {
  description = "Set audit.remote_anchor_url to this value."
  value       = local.use_domain ? "https://${var.custom_domain}" : aws_apigatewayv2_api.receiver.api_endpoint
}

output "bucket" {
  value = aws_s3_bucket.anchors.bucket
}

output "kms_key_arn" {
  description = "Current signing key. Its SHA-256 fingerprint is printed by scripts/provision.ts and pinned on each endpoint."
  value       = local.signing_key_arn
}

output "retention_days" {
  value = local.retention_days
}

output "provision_command" {
  description = "Run from anchor-receiver/ with admin credentials to enrol a device."
  value       = "node scripts/provision.ts --bucket ${aws_s3_bucket.anchors.bucket} --key ${local.signing_key_arn} --url ${local.use_domain ? "https://${var.custom_domain}" : aws_apigatewayv2_api.receiver.api_endpoint} --device <output of: cortextrace device-id> --out anchor-token.json"
}
