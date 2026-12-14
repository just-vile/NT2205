#!/bin/bash
# GĐ1 — cài k3s agent trên wk-01 / wk-02. Chạy lại được nhiều lần.
# Join token KHÔNG nằm trong user_data (IMDS/API AWS đọc được user_data): token được lấy từ cp-01
# qua SSH và ghi vào /etc/rancher/k3s/agent-token (0600) bởi scripts/lab.sh k3s trước khi chạy file này.
# Khi chạy từ cloud-init lần đầu (chưa có token), script chỉ ghi cấu hình rồi thoát; join làm sau qua SSH.
set -euo pipefail

: "${K3S_VERSION:?thiếu K3S_VERSION (xem infra/cloud-init/k3s.env)}"
: "${NODE_IP:?thiếu NODE_IP}"
: "${NODE_ROLE:?thiếu NODE_ROLE (app|security)}"
SERVER_URL="${SERVER_URL:-https://10.20.1.10:6443}"

install -d -m 0755 /etc/rancher/k3s
taints=""
# wk-02 chỉ chạy dịch vụ bảo mật (Vault, Keycloak, PostgreSQL, OPA, STS, quan sát): taint để
# workload ứng dụng và pod rogue không bao giờ được lập lịch cùng node (05-architecture §3.1).
[[ "$NODE_ROLE" == security ]] && taints='node-taint: ["nt2205.lab/role=security:NoSchedule"]'
cat > /etc/rancher/k3s/config.yaml <<EOF
server: ${SERVER_URL}
token-file: /etc/rancher/k3s/agent-token
node-ip: ${NODE_IP}
node-label: ["nt2205.lab/role=${NODE_ROLE}"]
${taints}
EOF

if [[ ! -s /etc/rancher/k3s/agent-token ]]; then
  echo "Chưa có /etc/rancher/k3s/agent-token: bỏ qua join (chạy scripts/lab.sh k3s từ laptop)."
  exit 0
fi

if ! command -v k3s >/dev/null || [[ "$(k3s --version | head -1 | awk '{print $3}')" != "$K3S_VERSION" ]]; then
  curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="$K3S_VERSION" INSTALL_K3S_EXEC="agent" sh -
else
  systemctl restart k3s-agent
fi
mkdir -p /etc/nt2205
echo "k3s agent $(k3s --version | head -1 | awk '{print $3}') role=${NODE_ROLE}" | tee /etc/nt2205/k3s
