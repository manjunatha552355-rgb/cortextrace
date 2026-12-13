variable "region" {
  description = "AWS region for every resource."
  type        = string
  default     = "ap-south-1"
}

variable "name_prefix" {
  description = "Prefix for resource names. The bucket name also gets the account id and region appended."
  type        = string
  default     = "cortextrace-anchors"
  validation {
    condition     = can(regex("^[a-z0-9-]{3,30}$", var.name_prefix))
    error_message = "name_prefix must be 3-30 characters of lower-case letters, digits and hyphens."
  }
}

variable "retention_days" {
  description = "Object Lock (COMPLIANCE) retention for anchors. Matches audit.retention_years (7 years) by default. Ignored when test_mode is true."
  type        = number
  default     = 2555
  validation {
    condition     = var.retention_days >= 1 && var.retention_days <= 36500
    error_message = "retention_days must be between 1 and 36500."
  }
}

variable "test_mode" {
  description = "TEST MODE: Object Lock retention of 1 day, short log retention, and force_destroy on the bucket so test data can be cleaned up after a day. Never use for real audit data."
  type        = bool
  default     = false
}

variable "lambda_runtime" {
  description = "Lambda runtime. The bundle targets Node 22+, so nodejs22.x also works if nodejs24.x is not offered in your region."
  type        = string
  default     = "nodejs24.x"
}

variable "throttle_rate_limit" {
  description = "Steady-state requests per second for the whole API (cost and abuse ceiling)."
  type        = number
  default     = 20
}

variable "throttle_burst_limit" {
  description = "Burst requests for the whole API."
  type        = number
  default     = 50
}

variable "signing_key_arn" {
  description = "Leave empty to sign with the key this module creates. After rotating with scripts/rotate-key.ts, set the new key's ARN here. Never delete the old key while its anchors must stay verifiable."
  type        = string
  default     = ""
}

# ---- Optional: custom domain with mutual TLS (M4 device certificates) ----
variable "custom_domain" {
  description = "Optional custom domain (for example anchors.example.com). Required for mTLS. Leave empty to use the default execute-api URL."
  type        = string
  default     = ""
}

variable "certificate_arn" {
  description = "ACM certificate ARN for custom_domain (same region)."
  type        = string
  default     = ""
}

variable "mtls_truststore_uri" {
  description = "Optional s3://bucket/key of a PEM bundle of device CA certificates. When set, every request must present a client certificate signed by it, and the default execute-api endpoint is disabled so mTLS cannot be bypassed."
  type        = string
  default     = ""
}
