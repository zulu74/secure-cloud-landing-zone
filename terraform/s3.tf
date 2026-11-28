# s3.tf
# A bucket configured the way every "S3 bucket left open to the
# internet" headline wishes it had been: encrypted at rest, versioned,
# fully blocked from public access, and shipping its own access logs.
#
# The logs bucket gets the SAME hardening as the data bucket — a log
# bucket left open/unencrypted is its own finding, and checkov (rightly)
# flags it if you harden only the "primary" bucket and forget the one
# collecting its access history.

resource "aws_s3_bucket" "logs" {
  # S3 server access logging cannot deliver into a bucket whose default
  # encryption is SSE-KMS: AWS warns the log objects "might be created but
  # encrypted with a key that you can't access". So this one bucket uses
  # SSE-S3 (AES256) on purpose, and the KMS-by-default check is accepted here
  # only. Everything else in the project stays on KMS.
  # https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshooting-server-access-logging.html
  #checkov:skip=CKV_AWS_145:Access-log destination buckets must use SSE-S3, not SSE-KMS
  bucket        = "${var.project_name}-access-logs"
  force_destroy = var.allowed_log_bucket_force_destroy

  tags = {
    Name    = "${var.project_name}-access-logs"
    Purpose = "server-access-logging"
  }
}

resource "aws_s3_bucket" "data" {
  bucket = "${var.project_name}-data"

  tags = {
    Name        = "${var.project_name}-data"
    Environment = var.environment
  }
}

# --- versioning (CKV_AWS_21) --------------------------------------------

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

# --- encryption (CKV_AWS_145) --------------------------------------------

resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256" # see the note on aws_s3_bucket.logs
    }
  }
}

# --- public access block (CKV2_AWS_6) ------------------------------------

resource "aws_s3_bucket_public_access_block" "data" {
  bucket = aws_s3_bucket.data.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket = aws_s3_bucket.logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# --- lifecycle management (CKV2_AWS_61) -----------------------------------
# Expire old object versions rather than let a versioned bucket grow
# forever — a real cost/ops control, not just a security checkbox.

resource "aws_s3_bucket_lifecycle_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    id     = "expire-noncurrent-versions"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }

    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    id     = "expire-old-logs"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }

    expiration {
      days = 365
    }

    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }
}

# --- access logging ---------------------------------------------------
# With ACLs disabled (the S3 default), log delivery is authorised by a bucket
# policy for the logging service principal, not by an ACL grant. Without this
# statement Terraform applies cleanly but no logs ever arrive. The conditions
# limit it to this one source bucket in this account (confused-deputy guard).

data "aws_iam_policy_document" "logs_bucket" {
  statement {
    sid       = "S3ServerAccessLogsDelivery"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.logs.arn}/data-bucket-access-logs/*"]

    principals {
      type        = "Service"
      identifiers = ["logging.s3.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [aws_s3_bucket.data.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = data.aws_iam_policy_document.logs_bucket.json

  # Applying a policy while the public access block is still being created can
  # fail with a conflicting-operation error.
  depends_on = [aws_s3_bucket_public_access_block.logs]
}

resource "aws_s3_bucket_logging" "data" {
  bucket        = aws_s3_bucket.data.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "data-bucket-access-logs/"

  depends_on = [aws_s3_bucket_policy.logs]
}

# --- deliberately accepted findings ---------------------------------------
# checkov also flags CKV_AWS_144 (cross-region replication) and
# CKV2_AWS_62 (event notifications) for both buckets. Both are real
# best practices for production — but out of scope for a single-region
# dev/demo landing zone with no downstream consumer for event
# notifications to call. Documenting *why* a finding is accepted,
# instead of silently suppressing it, is the actual governance practice;
# see .checkov.yaml for the scoped skip with justification.
