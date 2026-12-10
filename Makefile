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
        infra-init infra-plan infra-apply infra-destroy fmt deploy unseal test         vault-tls vault-spire probe-image spire gd2-verify gd2-tests gd2-measure gd2-rotation \
        images gd3-deploy gd3-verify gd3-tests gd3-rotation gd3-coldwake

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
rebuild:       ## Xóa cụm rồi dựng lại từ đầu: k3s-reset → k3s → deploy → vault → pki → tls → SPIRE → smoke
	bash scripts/cluster.sh rebuild

# ---- GĐ2: identity plane (SPIRE), Track A/B
vault-tls:     ## Chứng chỉ server Vault từ pki_int → listener TLS 1.3 (khởi động lại + unseal)
	bash vault/vault.sh tls
vault-spire:   ## Vault Kubernetes auth + policy spire-upstream (chỉ pki_int/root/sign-intermediate)
	bash vault/vault.sh spire
probe-image:   ## Build svid-probe (+ biến thể alt), nạp vào containerd wk-01/wk-02
	bash scripts/gd2.sh image
spire:         ## helm install SPIRE (Server/Agent/CSI/OIDC) + ClusterSPIFFEID + identity probe
	bash scripts/cluster.sh deploy spire probes
gd2-verify:    ## SPIFFE ID từng service, chain Root→Vault→SPIRE→SVID, OIDC/JWT, Vault scope → docs/GD2/evidence/
	bash scripts/gd2.sh verify
gd2-tests:     ## Track A (5 replica/2 node) + pod lạ/sai SA/sai image không nhận SVID
	bash scripts/gd2.sh track-a && bash scripts/gd2.sh negative
gd2-measure:   ## Track B: thời gian cấp SVID khi pod start (10 lần) + cold start Knative (8 lần)
	bash scripts/gd2.sh latency 10 && bash scripts/gd2.sh coldstart 8
gd2-rotation:  ## Gom sự kiện xoay vòng SVID (cần probe chạy ≥ 1 giờ) rồi xuất evidence/D2_credential_lifecycle.csv
	bash scripts/gd2.sh rotation && bash scripts/gd2.sh csv
# ---- GĐ3: xác thực service-to-service (Track C, D)
images:        ## Build order/payment/report-svc + gateway, push GHCR (hoặc nạp containerd), ghim digest vào manifest + ClusterSPIFFEID
	bash scripts/gd3.sh images
gd3-deploy:    ## ClusterSPIFFEID (digest mới) + registry ConfigMap + services/k8s/gd3.yaml
	bash scripts/gd3.sh deploy
gd3-verify:    ## Luồng dương: order→payment mTLS; order→gateway→Kourier→payment (RFC 9421) → docs/GD3/evidence/
	bash scripts/gd3.sh verify
gd3-tests:     ## Test âm Track C + D (sai ID, hết hạn, sai trust domain, CA tự ký, phát lại, sửa) → evidence/D3_authentication.csv
	bash scripts/gd3.sh negative
gd3-rotation:  ## Bằng chứng tự nạp lại SVID khi xoay vòng (chạy khi pod đã sống ≥ 30 phút)
	bash scripts/gd3.sh rotation
gd3-coldwake:  ## Đường mTLS trực tiếp khi payment-svc ở 0 pod (wake qua Kourier rồi thử lại)
	bash scripts/gd3.sh coldwake
test:          ## pytest trustkit trong image Linux (GĐ4 thêm opa test)
	bash scripts/gd3.sh test
