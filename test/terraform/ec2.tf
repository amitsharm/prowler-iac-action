# Intentionally misconfigured EC2 instance for testing Prowler IaC scanning
resource "aws_instance" "test_instance" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t2.micro"

  # Missing metadata options (IMDSv2 not enforced) - should trigger a finding
  # Missing encryption on root volume - should trigger a finding
  # Missing monitoring - should trigger a finding
}

resource "aws_security_group" "test_sg" {
  name        = "test-open-sg"
  description = "Intentionally open security group"

  # Open to the world - should trigger a critical finding
  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
