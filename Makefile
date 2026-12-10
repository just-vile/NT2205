# Lệnh hằng ngày: lab-up, lab-down, deploy, unseal, test  (kế hoạch, mục "Hạ tầng dưới dạng code")
# Windows: chạy make từ Git Bash (winget install ezwinports.make); không có make thì gọi thẳng các script bên dưới.
SHELL := bash
TF    := terraform -chdir=infra
# Root CA offline cần SoftHSM2: trên Windows chạy trong WSL (Ubuntu), trên Linux chạy trực tiếp.
ifeq ($(OS),Windows_NT)
PKI   := MSYS_NO_PATHCONV=1 wsl -d Ubuntu -e bash pki/root-ca.sh
else
PKI   := bash pki/root-ca.sh
endif

.PHONY: help lab-up lab-down lab-status lab-ip ssh-config tfvars gd0-check \
        infra-init infra-plan infra-apply infra-destroy fmt deploy unseal test

help:
	@grep -E '^[a-z0-9-]+:.*?## ' $(MAKEFILE_LIST) | awk -F':.*?## ' '{printf "  %-14s %s\n", $$1, $$2}'

lab-up:        ## Bật 3 EC2 (tag project=nt2205), sinh lại infra/ssh_config
	bash scripts/lab.sh up
lab-down:      ## Tắt 3 EC2
	bash scripts/lab.sh down
lab-status:    ## Trạng thái, IP, IMDS của 3 EC2
	bash scripts/lab.sh status
lab-ip:        ## IP nhà đổi: cập nhật rule SSH 22/tcp theo IP hiện tại
	bash scripts/lab.sh ip
ssh-config:    ## Sinh infra/ssh_config
	bash scripts/lab.sh ssh-config
tfvars:        ## Sinh infra/terraform.tfvars (admin_cidr = IP hiện tại/32)
	bash scripts/lab.sh tfvars
gd0-check:     ## Kiểm tra điều kiện hoàn thành GĐ0, ghi docs/GD0/evidence/
	bash scripts/lab.sh check

infra-init:    ## terraform init (state local)
	$(TF) init
infra-plan:    ## terraform plan
	$(TF) plan -out=tfplan
infra-apply:   ## terraform apply plan đã duyệt
	$(TF) apply tfplan
infra-destroy: ## Xóa toàn bộ hạ tầng AWS (chỉ sau buổi bảo vệ, GĐ8)
	$(TF) destroy
fmt:           ## terraform fmt + validate
	$(TF) fmt -recursive && $(TF) validate

# ---- GĐ1: cụm k3s, thành phần Helm, PKI, baseline P0
k3s:           ## Cài k3s server (cp-01) + join 2 agent, token lấy qua SSH
	bash scripts/cluster.sh k3s
k3s-reset:     ## GỠ k3s trên cả 3 máy (xóa toàn bộ dữ liệu cụm, kể cả Vault)
	bash scripts/cluster.sh k3s-reset
p0-image:      ## Build image baseline P0 (docker) và nạp vào containerd của wk-01
	bash scripts/cluster.sh p0-image
deploy:        ## helm install Knative, Vault, Keycloak, PostgreSQL, OPA, Loki/Grafana, baseline P0 (values trong platform/)
	bash scripts/cluster.sh deploy
verify:        ## Kiểm tra cụm (node, pod, PSA, Knative scale-to-zero, DB TLS), ghi docs/GD1/evidence/
	bash scripts/cluster.sh verify
vault-init:    ## vault operator init Shamir 5/3, mảnh mã hóa trên laptop, thu hồi root token
	bash vault/vault.sh init
unseal:        ## Unseal Vault bằng 3/5 mảnh Shamir từ laptop (sau mỗi lần lab-up)
	bash vault/vault.sh unseal
vault-status:  ## vault status
	bash vault/vault.sh status
pki-root:      ## Root CA offline: token SoftHSM2 + khóa P-384 + chứng chỉ Root (laptop)
	$(PKI) init
pki-show:      ## Đối tượng trong token SoftHSM2 + chứng chỉ Root
	$(PKI) show
pki-intermediate: ## CSR trong Vault → Root ký → nạp chain → openssl verify (ghi bằng chứng)
	bash vault/vault.sh pki
pki-verify:    ## openssl verify Root → Intermediate đang dùng trong Vault
	bash vault/vault.sh verify
p0-smoke:      ## Luồng đặt hàng baseline P0 + minh họa điểm yếu, ghi bằng chứng
	bash services/p0/smoke.sh
rebuild:       ## Xóa cụm rồi dựng lại từ đầu: k3s-reset → k3s → deploy → vault → pki → p0-smoke
	bash scripts/cluster.sh rebuild
test:          ## (GĐ3+) pytest + opa test
	@echo "Chưa hiện thực — GĐ3"; exit 1
