data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  retention_days     = var.test_mode ? 1 : var.retention_days
  log_retention_days = var.test_mode ? 3 : 365
  bucket_name        = "${var.name_prefix}-${data.aws_caller_identity.current.account_id}-${var.region}"
  use_domain         = var.custom_domain != ""
  use_mtls           = local.use_domain && var.mtls_truststore_uri != ""
  # After a rotation (scripts/rotate-key.ts) the Lambda signs with signing_key_arn; the managed key stays for old anchors.
  signing_key_arn = var.signing_key_arn != "" ? var.signing_key_arn : aws_kms_key.signing.arn
}

# ---------------------------------------------------------------- S3: write-once anchor storage
resource "aws_s3_bucket" "anchors" {
  bucket              = local.bucket_name
  object_lock_enabled = true
  # Locked object versions still cannot be deleted before their retention ends, even with force_destroy.
  force_destroy = var.test_mode
}

resource "aws_s3_bucket_versioning" "anchors" {
  bucket = aws_s3_bucket.anchors.id
  versioning_configuration { status = "Enabled" }
}

# Default COMPLIANCE retention as a backstop; the Lambda also sets retention explicitly on every anchor.
# Overwrites (heads, device revocations) create new versions, which Object Lock allows.
resource "aws_s3_bucket_object_lock_configuration" "anchors" {
  bucket = aws_s3_bucket.anchors.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = local.retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.anchors]
}

resource "aws_s3_bucket_public_access_block" "anchors" {
  bucket                  = aws_s3_bucket.anchors.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "anchors" {
  bucket = aws_s3_bucket.anchors.id
  rule { object_ownership = "BucketOwnerEnforced" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "anchors" {
  bucket = aws_s3_bucket.anchors.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

# Old head pointers are only needed until their lock expires.
resource "aws_s3_bucket_lifecycle_configuration" "anchors" {
  bucket = aws_s3_bucket.anchors.id
  rule {
    id     = "expire-old-heads"
    status = "Enabled"
    filter { prefix = "heads/" }
    noncurrent_version_expiration { noncurrent_days = local.retention_days + 1 }
  }
  depends_on = [aws_s3_bucket_versioning.anchors]
}

resource "aws_s3_bucket_policy" "anchors" {
  bucket = aws_s3_bucket.anchors.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.anchors.arn, "${aws_s3_bucket.anchors.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      ], var.test_mode ? [] : [
      {
        # Belt and braces on top of COMPLIANCE Object Lock: nobody, root included, may even attempt to delete anchors.
        # (Retention itself cannot be shortened in COMPLIANCE mode; setting it on upload stays allowed for the Lambda.)
        # Left out in test mode so the bucket can be emptied once the 1-day lock expires.
        Sid       = "DenyAnchorDeletion"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
        Resource  = ["${aws_s3_bucket.anchors.arn}/anchors/*", "${aws_s3_bucket.anchors.arn}/keys/rotations/*"]
      },
    ])
  })
  depends_on = [aws_s3_bucket_public_access_block.anchors]
}

# ---------------------------------------------------------------- KMS: signing key that never leaves KMS
resource "aws_kms_key" "signing" {
  description              = "Cortextrace audit anchor signing key"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = var.test_mode ? 7 : 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
    ]
  })
}

resource "aws_kms_alias" "signing" {
  name          = "alias/${var.name_prefix}-signing"
  target_key_id = aws_kms_key.signing.key_id
}

# ---------------------------------------------------------------- IAM: least privilege for the Lambda
resource "aws_iam_role" "lambda" {
  name = "${var.name_prefix}-lambda"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "lambda" {
  name = "anchor-receiver"
  role = aws_iam_role.lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "Logs", Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.lambda.arn}:*" },
      { Sid = "ReadRecords", Effect = "Allow", Action = ["s3:GetObject"], Resource = ["${aws_s3_bucket.anchors.arn}/devices/*", "${aws_s3_bucket.anchors.arn}/anchors/*", "${aws_s3_bucket.anchors.arn}/heads/*", "${aws_s3_bucket.anchors.arn}/keys/*"] },
      # PutObjectRetention is needed to set the lock on upload; the bucket policy denies changing it afterwards.
      { Sid = "WriteAnchors", Effect = "Allow", Action = ["s3:PutObject", "s3:PutObjectRetention"], Resource = "${aws_s3_bucket.anchors.arn}/anchors/*" },
      { Sid = "WriteHeads", Effect = "Allow", Action = ["s3:PutObject"], Resource = "${aws_s3_bucket.anchors.arn}/heads/*" },
      { Sid = "ListAnchors", Effect = "Allow", Action = ["s3:ListBucket"], Resource = aws_s3_bucket.anchors.arn, Condition = { StringLike = { "s3:prefix" = ["anchors/*", "keys/rotations/*"] } } },
      # Only the current signing key. Rotation records are written by an admin (scripts/rotate-key.ts), never by the Lambda.
      { Sid = "Sign", Effect = "Allow", Action = ["kms:Sign", "kms:GetPublicKey"], Resource = local.signing_key_arn },
    ]
  })
}

# ---------------------------------------------------------------- Lambda
data "archive_file" "lambda" {
  type        = "zip"
  source_file = "${path.module}/../dist/handler.mjs"
  output_path = "${path.module}/.build/handler.zip"
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${var.name_prefix}"
  retention_in_days = local.log_retention_days
}

resource "aws_lambda_function" "receiver" {
  function_name    = var.name_prefix
  role             = aws_iam_role.lambda.arn
  runtime          = var.lambda_runtime
  handler          = "handler.handler"
  architectures    = ["arm64"]
  memory_size      = 256
  timeout          = 10
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  environment {
    variables = {
      ANCHOR_BUCKET  = aws_s3_bucket.anchors.bucket
      KMS_KEY_ID     = local.signing_key_arn
      RETENTION_DAYS = tostring(local.retention_days)
      NODE_OPTIONS   = "--enable-source-maps"
    }
  }
  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.lambda.name
  }
  depends_on = [aws_iam_role_policy.lambda]
}

# ---------------------------------------------------------------- API Gateway (HTTP API, HTTPS only)
resource "aws_apigatewayv2_api" "receiver" {
  name                         = var.name_prefix
  protocol_type                = "HTTP"
  disable_execute_api_endpoint = local.use_mtls
}

resource "aws_apigatewayv2_integration" "receiver" {
  api_id                 = aws_apigatewayv2_api.receiver.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.receiver.invoke_arn
  payload_format_version = "2.0"
  timeout_milliseconds   = 10000
}

resource "aws_apigatewayv2_route" "routes" {
  for_each  = toset(["POST /v1/anchors", "GET /v1/anchors/{device_id}", "GET /v1/keys", "GET /v1/health"])
  api_id    = aws_apigatewayv2_api.receiver.id
  route_key = each.value
  target    = "integrations/${aws_apigatewayv2_integration.receiver.id}"
}

resource "aws_cloudwatch_log_group" "api" {
  name              = "/aws/apigateway/${var.name_prefix}"
  retention_in_days = local.log_retention_days
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.receiver.id
  name        = "$default"
  auto_deploy = true
  default_route_settings {
    throttling_rate_limit  = var.throttle_rate_limit
    throttling_burst_limit = var.throttle_burst_limit
  }
  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api.arn
    # No headers or bodies: tokens never reach the logs.
    format = jsonencode({ requestId = "$context.requestId", ip = "$context.identity.sourceIp", time = "$context.requestTime", route = "$context.routeKey", status = "$context.status", latencyMs = "$context.responseLatency" })
  }
}

resource "aws_lambda_permission" "apigw" {
  statement_id  = "AllowApiGateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.receiver.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.receiver.execution_arn}/*/*"
}

# ---------------------------------------------------------------- Optional custom domain + mTLS
resource "aws_apigatewayv2_domain_name" "receiver" {
  count       = local.use_domain ? 1 : 0
  domain_name = var.custom_domain
  domain_name_configuration {
    certificate_arn = var.certificate_arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }
  dynamic "mutual_tls_authentication" {
    for_each = local.use_mtls ? [1] : []
    content { truststore_uri = var.mtls_truststore_uri }
  }
}

resource "aws_apigatewayv2_api_mapping" "receiver" {
  count       = local.use_domain ? 1 : 0
  api_id      = aws_apigatewayv2_api.receiver.id
  domain_name = aws_apigatewayv2_domain_name.receiver[0].id
  stage       = aws_apigatewayv2_stage.default.id
}
