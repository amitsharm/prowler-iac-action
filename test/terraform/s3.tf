# Intentionally misconfigured S3 bucket for testing Prowler IaC scanning
resource "aws_s3_bucket" "test_bucket" {
  bucket = "prowler-iac-action-test-bucket"
}

# Missing encryption configuration - should trigger a finding
# Missing versioning - should trigger a finding
# Missing public access block - should trigger a finding
# Missing logging - should trigger a finding
