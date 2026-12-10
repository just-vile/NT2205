# GĐ0 — Hạ tầng AWS tối giản cho lab Topic 26 (NT2205)
# VPC riêng + 1 public subnet + security group lab-nodes + 3 EC2 Ubuntu 24.04.
# Không NAT Gateway, không Elastic IP, không IAM instance profile, IMDSv2 bắt buộc (hop limit 1).

locals {
  name = var.project
}

# ---------------------------------------------------------------- AMI
# Ubuntu Server 24.04 LTS (Noble), amd64, của Canonical.
data "aws_ami" "ubuntu_noble" {
  most_recent = true
  owners      = ["099720109477"] # Canonical

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
  filter {
    name   = "architecture"
    values = ["x86_64"]
  }
  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

# ---------------------------------------------------------------- Mạng
resource "aws_vpc" "lab" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "${local.name}-vpc" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "${local.name}-igw" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = var.public_subnet_cidr
  availability_zone       = var.availability_zone
  map_public_ip_on_launch = true # IPv4 công khai tự cấp, không dùng Elastic IP
  tags                    = { Name = "${local.name}-public-1" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
  tags = { Name = "${local.name}-rt-public" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# Default SG của VPC: xóa hết rule để không máy nào vô tình dùng nó.
resource "aws_default_security_group" "lockdown" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "${local.name}-default-sg-locked" }
}

# ---------------------------------------------------------------- Security group lab-nodes
resource "aws_security_group" "lab_nodes" {
  name        = "lab-nodes"
  description = "Topic 26 lab: intra-group all traffic; SSH only from admin /32"
  vpc_id      = aws_vpc.lab.id
  tags        = { Name = "lab-nodes" }
}

# Mọi lưu lượng giữa các máy cùng group: k3s API 6443, kubelet 10250,
# flannel VXLAN 8472/udp, SPIRE 8081, etcd/metrics... Quyết định tin cậy
# của ứng dụng KHÔNG dựa vào rule này (I1) — đây chỉ là kết nối mạng.
resource "aws_vpc_security_group_ingress_rule" "intra_group" {
  security_group_id            = aws_security_group.lab_nodes.id
  referenced_security_group_id = aws_security_group.lab_nodes.id
  ip_protocol                  = "-1"
  description                  = "All traffic between lab nodes"
  tags                         = { Name = "intra-group" }
}

resource "aws_vpc_security_group_ingress_rule" "ssh_admin" {
  for_each          = toset(var.admin_cidrs)
  security_group_id = aws_security_group.lab_nodes.id
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  description       = "SSH from admin laptop only"
  tags              = { Name = "ssh-admin" }
}

resource "aws_vpc_security_group_egress_rule" "all_out" {
  security_group_id = aws_security_group.lab_nodes.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
  description       = "Outbound for apt, container images, Helm charts"
  tags              = { Name = "egress-all" }
}

# ---------------------------------------------------------------- EC2 Instance Connect Endpoint (tùy chọn)
# Đường SSH không phụ thuộc IP nguồn: laptop mở tunnel qua API AWS (xác thực IAM + SigV4),
# endpoint nối vào 22/tcp của máy bằng IP riêng. Không tính phí, không cần IAM role trên EC2.
# Dùng khi IP egress của laptop thay đổi liên tục (VPN như Cloudflare WARP), nên rule /32 không ổn định.
resource "aws_security_group" "eice" {
  count       = var.enable_eice ? 1 : 0
  name        = "lab-eice"
  description = "EC2 Instance Connect Endpoint: egress SSH to lab-nodes only"
  vpc_id      = aws_vpc.lab.id
  tags        = { Name = "lab-eice" }
}

resource "aws_vpc_security_group_egress_rule" "eice_to_nodes" {
  count                        = var.enable_eice ? 1 : 0
  security_group_id            = aws_security_group.eice[0].id
  referenced_security_group_id = aws_security_group.lab_nodes.id
  ip_protocol                  = "tcp"
  from_port                    = 22
  to_port                      = 22
  description                  = "SSH to lab nodes"
}

resource "aws_vpc_security_group_ingress_rule" "ssh_from_eice" {
  count                        = var.enable_eice ? 1 : 0
  security_group_id            = aws_security_group.lab_nodes.id
  referenced_security_group_id = aws_security_group.eice[0].id
  ip_protocol                  = "tcp"
  from_port                    = 22
  to_port                      = 22
  description                  = "SSH via EC2 Instance Connect Endpoint (IAM-authenticated)"
  tags                         = { Name = "ssh-eice" }
}

resource "aws_ec2_instance_connect_endpoint" "lab" {
  count              = var.enable_eice ? 1 : 0
  subnet_id          = aws_subnet.public.id
  security_group_ids = [aws_security_group.eice[0].id]
  preserve_client_ip = false
  tags               = { Name = "${local.name}-eice" }
}

# ---------------------------------------------------------------- SSH key
resource "aws_key_pair" "lab" {
  key_name   = "${local.name}-lab"
  public_key = file(pathexpand(var.ssh_public_key_path))
}

# ---------------------------------------------------------------- EC2
resource "aws_instance" "node" {
  for_each = var.nodes

  ami                         = data.aws_ami.ubuntu_noble.id
  instance_type               = each.value.instance_type
  subnet_id                   = aws_subnet.public.id
  private_ip                  = each.value.private_ip
  vpc_security_group_ids      = [aws_security_group.lab_nodes.id]
  key_name                    = aws_key_pair.lab.key_name
  associate_public_ip_address = true
  # Không gắn iam_instance_profile: máy không có credential AWS (AT-15).

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 bắt buộc
    http_put_response_hop_limit = 1          # pod (thêm 1 hop qua CNI) không lấy được token
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = each.value.volume_gb
    encrypted             = true
    delete_on_termination = true
    tags                  = { Name = "${each.key}-root" }
  }

  # GĐ0 base.sh + GĐ1 cài k3s (server trên cp-01; agent trên worker chỉ ghi cấu hình,
  # join bằng token lấy qua SSH: scripts/lab.sh k3s). Chỉ có hiệu lực với máy tạo mới
  # vì user_data nằm trong ignore_changes; máy đang chạy dùng cùng script qua SSH.
  user_data = <<-EOT
    ${templatefile("${path.module}/cloud-init/base.sh", { hostname = each.key, role = each.value.role })}
    # ---- GĐ1: k3s
    set -a
    ${file("${path.module}/cloud-init/k3s.env")}
    NODE_IP=${each.value.private_ip}
    NODE_ROLE=${replace(each.value.role, "worker-", "")}
    set +a
    ${file("${path.module}/cloud-init/${each.value.role == "control-plane" ? "k3s-server.sh" : "k3s-agent.sh"}")}
  EOT

  tags = {
    Name = each.key
    role = each.value.role
  }

  lifecycle {
    # AMI Ubuntu mới ra không được phép thay máy đang dùng.
    ignore_changes = [ami, user_data]
  }
}

# ---------------------------------------------------------------- AWS Budgets (tùy chọn)
resource "aws_budgets_budget" "monthly" {
  count        = var.budget_email == "" ? 0 : 1
  name         = "${local.name}-lab-monthly"
  budget_type  = "COST"
  limit_amount = "100"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = [50, 100]
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "ABSOLUTE_VALUE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.budget_email]
    }
  }
}
