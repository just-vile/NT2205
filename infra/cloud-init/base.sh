#!/bin/bash
# GĐ0 — cloud-init tối thiểu cho mọi node (Terraform templatefile).
# Cài k3s nằm ở GĐ1 (infra/cloud-init/k3s-*.sh), không đặt ở đây.
set -euo pipefail

hostnamectl set-hostname "${hostname}"

# Phân giải tên các node trong lab (IP riêng cố định trong 10.20.1.0/24).
cat >> /etc/hosts <<'EOF'
10.20.1.10 cp-01
10.20.1.21 wk-01
10.20.1.22 wk-02
EOF

# Đồng hồ chính xác là điều kiện để kiểm tra hạn SVID/JWT (CR-04): dùng Amazon Time Sync.
mkdir -p /etc/chrony/sources.d
echo "server 169.254.169.123 prefer iburst minpoll 4 maxpoll 4" > /etc/chrony/sources.d/amazon-time-sync.sources
systemctl restart chrony || true

mkdir -p /etc/nt2205
echo "role=${role}" > /etc/nt2205/node-role
echo "GD0 base provisioned $(date -u +%FT%TZ)" > /etc/nt2205/provisioned
