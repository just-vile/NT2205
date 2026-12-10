#!/bin/bash
# GĐ1 — cài k3s server (control plane) trên cp-01. Chạy lại được nhiều lần (idempotent).
# Hai cách chạy, cùng một file:
#   1) cloud-init khi tạo máy mới (Terraform nối sau base.sh), hoặc
#   2) bash scripts/lab.sh k3s  (đẩy file này qua SSH vào máy đang chạy; user_data bị ignore_changes).
# Phiên bản ghim trong infra/cloud-init/k3s.env (nạp trước file này).
set -euo pipefail

: "${K3S_VERSION:?thiếu K3S_VERSION (xem infra/cloud-init/k3s.env)}"
: "${HELM_VERSION:?thiếu HELM_VERSION}"
NODE_IP="${NODE_IP:-10.20.1.10}"

install -d -m 0755 /etc/rancher/k3s
# Cấu hình k3s server:
# - tắt traefik/servicelb: ingress dùng Kourier (Knative), không cần LB công khai
# - secrets-encryption: Secret Kubernetes được mã hóa trong datastore (provider mặc định của k3s: aescbc)
# - taint CriticalAddonsOnly: chỉ CoreDNS/metrics-server/local-path (có toleration) và
#   thành phần hệ thống được phép chạy trên control plane (SPIRE Server ở GĐ2 thêm toleration)
cat > /etc/rancher/k3s/config.yaml <<EOF
node-ip: ${NODE_IP}
advertise-address: ${NODE_IP}
tls-san: ["cp-01", "${NODE_IP}", "127.0.0.1"]
write-kubeconfig-mode: "0600"
disable: ["traefik", "servicelb"]
secrets-encryption: true
node-label: ["nt2205.lab/role=control-plane"]
node-taint: ["CriticalAddonsOnly=true:NoExecute"]
kube-apiserver-arg:
  - "anonymous-auth=false"
EOF

if ! command -v k3s >/dev/null || [[ "$(k3s --version | head -1 | awk '{print $3}')" != "$K3S_VERSION" ]]; then
  curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="$K3S_VERSION" INSTALL_K3S_EXEC="server" sh -
else
  systemctl enable --now k3s
fi

# Chờ API server sẵn sàng.
for _ in $(seq 1 60); do k3s kubectl get --raw=/readyz >/dev/null 2>&1 && break; sleep 3; done

# kubeconfig cho user ubuntu (chỉ trên cp-01; laptop truy cập qua SSH).
install -d -o ubuntu -g ubuntu -m 0700 /home/ubuntu/.kube
install -o ubuntu -g ubuntu -m 0600 /etc/rancher/k3s/k3s.yaml /home/ubuntu/.kube/config
# kubectl của k3s mặc định đọc /etc/rancher/k3s/k3s.yaml (0600 root): trỏ KUBECONFIG cho mọi phiên SSH (pam_env).
grep -q '^KUBECONFIG=' /etc/environment || echo 'KUBECONFIG=/home/ubuntu/.kube/config' >> /etc/environment

# Helm (ghim phiên bản) để make deploy chạy trên cp-01.
if ! command -v helm >/dev/null || ! helm version --short 2>/dev/null | grep -q "^${HELM_VERSION}"; then
  tmp="$(mktemp -d)"
  curl -fsSL "https://get.helm.sh/helm-${HELM_VERSION}-linux-amd64.tar.gz" -o "$tmp/helm.tgz"
  curl -fsSL "https://get.helm.sh/helm-${HELM_VERSION}-linux-amd64.tar.gz.sha256sum" -o "$tmp/helm.sha256"
  (cd "$tmp" && echo "$(awk '{print $1}' helm.sha256)  helm.tgz" | sha256sum -c -)
  tar -xzf "$tmp/helm.tgz" -C "$tmp" && install -m 0755 "$tmp/linux-amd64/helm" /usr/local/bin/helm
  rm -rf "$tmp"
fi

echo "k3s server $(k3s --version | head -1 | awk '{print $3}') ready; helm $(helm version --short)" | tee /etc/nt2205/k3s
