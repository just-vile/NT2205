#!/usr/bin/env bash
# Bật/tắt và kiểm tra lab Topic 26 trên EC2.
# Lọc máy theo tag project=$PROJECT (mặc định nt2205), đúng tag Terraform gắn.
#
#   bash scripts/lab.sh up          # start 3 EC2, chờ running, in IP mới, sinh lại ssh_config
#   bash scripts/lab.sh down        # stop 3 EC2 (EBS giữ nguyên, hết tính phí giờ máy)
#   bash scripts/lab.sh status      # trạng thái + IP
#   bash scripts/lab.sh ssh-config  # sinh infra/ssh_config từ IP hiện tại
#   bash scripts/lab.sh tfvars      # sinh infra/terraform.tfvars với IP công khai hiện tại
#   bash scripts/lab.sh ip          # IP nhà đổi: cập nhật admin_cidr + rule SSH qua Terraform
#   bash scripts/lab.sh check       # kiểm tra điều kiện hoàn thành GĐ0, ghi bằng chứng
set -euo pipefail

PROJECT="${PROJECT:-nt2205}"
export AWS_PAGER=""
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INFRA="$ROOT/infra"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/nt2205-lab}"
SSH_CFG="$INFRA/ssh_config"
EVID="$ROOT/docs/GD0/evidence"
NODES=(cp-01 wk-01 wk-02)

# aws.exe trên Windows trả CRLF: luôn bỏ \r.
awsq() { aws "$@" | tr -d '\r'; }

ids() {
  awsq ec2 describe-instances \
    --filters "Name=tag:project,Values=$PROJECT" \
              "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[].Instances[].InstanceId' --output text
}

status() {
  awsq ec2 describe-instances \
    --filters "Name=tag:project,Values=$PROJECT" \
              "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'sort_by(Reservations[].Instances[], &Tags[?Key==`Name`]|[0].Value)[].[Tags[?Key==`Name`]|[0].Value, InstanceId, InstanceType, State.Name, PrivateIpAddress, PublicIpAddress || `-`, MetadataOptions.HttpTokens, MetadataOptions.HttpPutResponseHopLimit]' \
    --output table
}

my_ip() { curl -4 -fsS https://checkip.amazonaws.com | tr -d '\r\n '; }

# Các IP egress IPv4 của laptop. Qua VPN kiểu Cloudflare WARP, mỗi đích có thể thấy một IP khác,
# nên lấy mẫu nhiều dịch vụ + IP nguồn mà chính EC2 thấy (biến EXTRA_ADMIN_IPS).
admin_ips() {
  {
    for u in https://checkip.amazonaws.com https://api.ipify.org https://ipv4.icanhazip.com https://ifconfig.me; do
      for _ in 1 2 3; do curl -4 -fsS --max-time 5 "$u" 2>/dev/null; echo; done
    done
    for x in ${EXTRA_ADMIN_IPS:-}; do echo "$x"; done
    # Giữ các IP đã ghi trước đó (trừ khi RESET_ADMIN_IPS=1) để SSH không đứt khi VPN đổi IP qua lại.
    if [[ "${RESET_ADMIN_IPS:-0}" != 1 && -f "$INFRA/terraform.tfvars" ]]; then
      grep -E '^admin_cidrs' "$INFRA/terraform.tfvars" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+'
    fi
  } | tr -d '\r ' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u -t. -k1,1n -k2,2n -k3,3n -k4,4n
}

# Terraform là binary Windows: đổi /c/... sang C:/... nếu có cygpath.
native_path() { command -v cygpath >/dev/null && cygpath -m "$1" || echo "$1"; }

# WSL có HOME riêng (/home/<user>) nên không thấy khóa tạo bên Windows. Nếu thiếu, chép khóa từ
# /mnt/c/Users/*/.ssh/ sang ~/.ssh và đặt quyền 600 (ssh từ chối khóa 0777 trên /mnt/c).
ensure_key() {
  [[ -f "$SSH_KEY" ]] && return 0
  if grep -qi microsoft /proc/version 2>/dev/null; then
    local src; src="$(ls /mnt/c/Users/*/.ssh/"$(basename "$SSH_KEY")" 2>/dev/null | head -1)"
    if [[ -n "$src" ]]; then
      mkdir -p "$(dirname "$SSH_KEY")" && chmod 700 "$(dirname "$SSH_KEY")"
      cp "$src" "$SSH_KEY" && chmod 600 "$SSH_KEY"
      [[ -f "$src.pub" ]] && cp "$src.pub" "$SSH_KEY.pub" && chmod 644 "$SSH_KEY.pub"
      echo "Đã chép khóa SSH từ $src sang $SSH_KEY (WSL)"
      return 0
    fi
  fi
  echo "Không thấy khóa $SSH_KEY. Tạo bằng: ssh-keygen -t ed25519 -f $SSH_KEY (rồi terraform apply để cập nhật key pair)" >&2
  return 1
}

public_ip_of() {
  awsq ec2 describe-instances \
    --filters "Name=tag:project,Values=$PROJECT" "Name=tag:Name,Values=$1" "Name=instance-state-name,Values=running" \
    --query 'Reservations[0].Instances[0].PublicIpAddress' --output text
}

# cp-01 là điểm SSH duy nhất từ laptop (jump host); wk-01/wk-02 đi qua cp-01 bằng IP riêng.
# Lý do: laptop dùng VPN có nhiều IP egress (mỗi đích một IP), nên chỉ cần /32 tới MỘT đích ổn định.
# Rule 22/tcp từ admin /32 vẫn áp dụng cho cả 3 máy; IP riêng cố định nên known_hosts không đổi.
ssh_config() {
  local cp_ip; cp_ip="$(public_ip_of cp-01)"
  [[ "$cp_ip" == "None" || -z "$cp_ip" ]] && { echo "cp-01 chưa running"; return 1; }
  mkdir -p "$ROOT/.lab"
  # Đường dẫn dạng C:/... để cả ssh của Git Bash lẫn ssh.exe của Windows (PowerShell) đọc được.
  # Dùng "~" khi khóa ở vị trí mặc định: ssh của Git Bash, WSL và ssh.exe của Windows (PowerShell)
  # đều tự mở rộng "~" thành thư mục home của chính nó, nên một file ssh_config dùng được ở cả ba nơi.
  ensure_key || return 1
  local key kh="~/.ssh/nt2205-lab_known_hosts"
  if [[ "$SSH_KEY" == "$HOME/.ssh/nt2205-lab" ]]; then key="~/.ssh/nt2205-lab"; else key="$(native_path "$SSH_KEY")"; fi
  cat > "$SSH_CFG" <<EOF
Host cp-01 wk-01 wk-02
  User ubuntu
  IdentityFile "$key"
  IdentitiesOnly yes
  StrictHostKeyChecking accept-new
  UserKnownHostsFile "$kh"
  ServerAliveInterval 30

Host cp-01
  HostName $cp_ip
  HostKeyAlias cp-01

Host wk-01
  HostName 10.20.1.21
  ProxyJump cp-01

Host wk-02
  HostName 10.20.1.22
  ProxyJump cp-01
EOF
  echo "Đã ghi $SSH_CFG  (dùng: ssh -F infra/ssh_config cp-01 | wk-01 | wk-02)"
}

lab_ssh() { local n="$1"; shift; ssh -F "$SSH_CFG" -o ConnectTimeout=10 -o BatchMode=yes "$n" "$@"; }

wait_ssh() {
  for n in "${NODES[@]}"; do
    for _ in $(seq 1 30); do
      lab_ssh "$n" true 2>/dev/null && { echo "  $n: SSH OK"; continue 2; }
      sleep 5
    done
    echo "  $n: SSH chưa sẵn sàng" >&2
  done
}

case "${1:-status}" in
  up)
    I="$(ids)"; [[ -z "$I" ]] && { echo "Không có EC2 tag project=$PROJECT. Chạy terraform apply trước."; exit 1; }
    aws ec2 start-instances --instance-ids $I --query 'StartingInstances[].[InstanceId,CurrentState.Name]' --output text | tr -d '\r'
    aws ec2 wait instance-running --instance-ids $I
    status; ssh_config; wait_ssh
    echo "Nhắc: GĐ1 trở đi Vault ở trạng thái sealed sau mỗi lần bật — chạy make unseal."
    ;;
  down)
    I="$(ids)"; [[ -z "$I" ]] && { echo "Không có EC2 nào."; exit 0; }
    aws ec2 stop-instances --instance-ids $I --query 'StoppingInstances[].[InstanceId,CurrentState.Name]' --output text | tr -d '\r'
    aws ec2 wait instance-stopped --instance-ids $I
    status
    ;;
  status)     status ;;
  ssh-config) ssh_config ;;
  tfvars)
    list="$(admin_ips | sed 's|.*|"&/32"|' | paste -sd, - | sed 's/,/, /g')"
    [[ -z "$list" ]] && { echo "Không xác định được IP công khai"; exit 1; }
    cat > "$INFRA/terraform.tfvars" <<EOF
admin_cidrs         = [$list]
ssh_public_key_path = "$(native_path "$SSH_KEY.pub")"
EOF
    echo "Đã ghi infra/terraform.tfvars: admin_cidrs = [$list]"
    ;;
  ip)
    bash "$0" tfvars
    terraform -chdir="$INFRA" apply -auto-approve -target=aws_vpc_security_group_ingress_rule.ssh_admin
    ;;
  check)
    mkdir -p "$EVID"
    ssh_config >/dev/null
    out="$EVID/gd0-check-$(date -u +%Y%m%dT%H%M%SZ).txt"
    {
      echo "# GĐ0 completion check — $(date -u +%FT%TZ)"
      echo "## 1. Trạng thái EC2 (IMDSv2: HttpTokens=required, hop limit=1)"
      status
      echo
      echo "## 2. Security group lab-nodes"
      SG="$(awsq ec2 describe-security-groups --filters "Name=group-name,Values=lab-nodes" "Name=tag:project,Values=$PROJECT" --query 'SecurityGroups[0].GroupId' --output text)"
      awsq ec2 describe-security-group-rules --filters "Name=group-id,Values=$SG" \
        --query 'SecurityGroupRules[].[IsEgress, IpProtocol, FromPort, ToPort, CidrIpv4 || ReferencedGroupInfo.GroupId, Description]' --output table
      echo "IP admin hiện tại: $(my_ip)/32"
      echo
      echo "## 3. SSH từ laptop (IP admin) vào từng máy"
      for n in "${NODES[@]}"; do printf '%s: ' "$n"; lab_ssh "$n" 'echo "$(hostname) $(cat /etc/nt2205/node-role) $(lsb_release -ds) | nguồn SSH ${SSH_CLIENT%% *}"'; done
      echo
      echo "## 4. Thông nhau trong security group (từ cp-01 tới worker, IP riêng)"
      lab_ssh cp-01 'for h in wk-01 wk-02; do ping -c2 -W2 $h >/dev/null && echo "$h ICMP OK" || echo "$h ICMP FAIL"; nc -zvw3 $h 22 2>&1 | tail -1; done'
      echo "-- TCP 6443 và UDP 8472 (cổng k3s/flannel dự kiến): mở listener tạm trên wk-01"
      lab_ssh wk-01 'timeout 15 nc -lk 6443 >/dev/null 2>&1 & timeout 15 nc -luk 8472 > /tmp/udp8472.txt 2>&1 & sleep 1; echo started'
      lab_ssh cp-01 'nc -zvw3 wk-01 6443 2>&1 | tail -1; echo probe-8472 | nc -u -w2 wk-01 8472 || true'
      sleep 2
      lab_ssh wk-01 'grep -q probe-8472 /tmp/udp8472.txt && echo "UDP 8472 cp-01 -> wk-01 OK" || echo "UDP 8472 không nhận được"'
      echo
      echo "## 5. Từ Internet (laptop) tới cổng KHÔNG mở: phải timeout/refused"
      for n in "${NODES[@]}"; do
        ip="$(public_ip_of "$n")"
        for p in 6443 8081 8200 10250; do
          if timeout 4 bash -c "</dev/tcp/$ip/$p" 2>/dev/null; then echo "$n $ip:$p OPEN (SAI)"; else echo "$n $ip:$p closed/filtered (đúng)"; fi
        done
      done
      echo
      echo "## 6. IMDSv2 bắt buộc và không có IAM instance profile (trên cp-01)"
      lab_ssh cp-01 '
        code=$(curl -s -o /dev/null -w "%{http_code}" http://169.254.169.254/latest/meta-data/instance-id); echo "IMDSv1 (không token) -> HTTP $code (mong đợi 401)";
        TOK=$(curl -s -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 60");
        echo "IMDSv2 từ host (1 hop) -> instance-id $(curl -s -H "X-aws-ec2-metadata-token: $TOK" http://169.254.169.254/latest/meta-data/instance-id)";
        code=$(curl -s -o /dev/null -w "%{http_code}" -H "X-aws-ec2-metadata-token: $TOK" http://169.254.169.254/latest/meta-data/iam/security-credentials/); echo "iam/security-credentials -> HTTP $code (mong đợi 404: không có instance profile)"'
      echo "(Kiểm tra từ pod — thêm 1 hop — là AT-15, chạy sau khi có k3s ở GĐ1/GĐ6.)"
      echo
      echo "## 7. EBS mã hóa"
      awsq ec2 describe-volumes --filters "Name=tag:project,Values=$PROJECT" \
        --query 'Volumes[].[Tags[?Key==`Name`]|[0].Value, VolumeType, Size, Encrypted]' --output table
    } 2>&1 | tee "$out"
    echo "Bằng chứng: $out"
    ;;
  *) echo "Dùng: $0 {up|down|status|ssh-config|tfvars|ip|check}"; exit 2 ;;
esac
