resource "aws_security_group_rule" "ssh" {
  from_port   = 22
  cidr_blocks = ["0.0.0.0/0"]
}
resource "aws_s3_bucket_acl" "b" {
  acl = "public-read"
}
resource "aws_s3_bucket_public_access_block" "site" {
  bucket                  = aws_s3_bucket.site.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}
resource "aws_s3_account_public_access_block" "account" {
  block_public_policy     = true
  restrict_public_buckets = "false"
}
resource "aws_s3_bucket_public_access_block" "private" {
  bucket                  = aws_s3_bucket.private.id
  block_public_policy     = true
  restrict_public_buckets = true
  # block_public_policy   = false
}
resource "aws_s3_access_point" "reports" {
  bucket = aws_s3_bucket.reports.id
  name   = "reports"
  public_access_block_configuration {
    block_public_policy     = false
    restrict_public_buckets = false
  }
}
resource "aws_db_instance" "d" {
  publicly_accessible = true
  storage_encrypted   = false
}
resource "aws_db_instance" "private" {
  publicly_accessible = false
  storage_encrypted   = true # was = false
  # publicly_accessible = true
}
resource "azurerm_storage_container" "public" {
  name                  = "public"
  container_access_type = "blob"
}
resource "azurerm_storage_container" "private" {
  name                  = "private"
  container_access_type = "private"
}
resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.web.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
resource "aws_vpc_security_group_ingress_rule" "ssh_v6" {
  security_group_id = aws_security_group.web.id
  cidr_ipv6         = "::/0"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
resource "aws_vpc_security_group_ingress_rule" "office" {
  security_group_id = aws_security_group.web.id
  cidr_ipv4         = "203.0.113.0/24"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
resource "aws_vpc_security_group_egress_rule" "all_out" {
  security_group_id = aws_security_group.web.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}
resource /* standalone, with a note */ "aws_vpc_security_group_ingress_rule" "commented" {
  security_group_id = aws_security_group.web.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
resource "aws_vpc_security_group_ingress_rule" "conditional" {
  security_group_id = aws_security_group.web.id
  cidr_ipv4         = "0.0.0.0/0" == var.cidr ? "10.0.0.0/8" : var.cidr
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
resource "aws_security_group_rule" "all_out" {
  type        = "egress"
  cidr_blocks = ["0.0.0.0/0"]
}
resource "google_compute_firewall" "ssh" {
  name          = "allow-ssh"
  network       = "default"
  source_ranges = ["0.0.0.0/0"]
}
resource "google_compute_firewall" "internal" {
  name          = "allow-internal"
  network       = "default"
  source_ranges = ["10.0.0.0/8"]
}
resource "google_compute_firewall" "ipv6" {
  name          = "allow-ipv6"
  network       = "default"
  source_ranges = ["10.0.0.0/8", "::/0"]
}
resource "google_compute_firewall" "commented" {
  name    = "allow-off"
  network = "default"
  # source_ranges = ["0.0.0.0/0"]
}
resource "aws_s3_bucket_acl" "reports" {
  acl = "authenticated-read"
}
resource "aws_s3_bucket_acl" "private" {
  acl = "private"
  # acl = "authenticated-read"
}
