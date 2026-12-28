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
        images gd3-deploy gd3-verify gd3-tests gd3-rotation gd3-coldwake \
        gd4-platform gd4-deploy gd4-verify gd4-tests gd4-failclosed gd4-report realm-export \
        gd5-platform gd5-deploy gd5-verify gd5-tests gd5-tamper gd5-dbcreds rotate-kek gd5-audit gd5-secrets \
        gd5-dashboard gd5-report gd5-disk \
        gd6-attacks gd6-bench gd6-cold gd6-report gd6-down \
        gd7 gd7-pqc gd7-d1 gd7-d9 gd7-trace \
        gd8-preflight gd8-scene gd8-demo gd8-offline gd8-grafana gd8-clean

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
images:        ## Build order/payment/report-svc + gateway + sts (GĐ4), push GHCR (hoặc nạp containerd), ghim digest vào manifest + ClusterSPIFFEID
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
# ---- GĐ4: phân quyền (Track E: OPA/Rego, PEP fail-closed) và ủy quyền (Track F: STS RFC 8693)
gd4-platform:  ## Vault Transit + JWT auth (sts), chứng chỉ pki_int OPA/Keycloak/gateway, OPA + policy, Keycloak realm
	bash scripts/gd4.sh platform
gd4-deploy:    ## Registry v3 + 5 service (sts mới) — image ghim digest
	bash scripts/gd4.sh deploy
gd4-verify:    ## Luồng dương user → gateway → order-svc → sts → payment-svc (2 đường) → docs/GD4/evidence/
	bash scripts/gd4.sh verify
gd4-tests:     ## AT-08 authenticated-but-unauthorized, AT-10 forward token, AT-11 leo quyền (≈ 4 phút)
	bash scripts/gd4.sh authz
gd4-failclosed: ## AT-09: OPA 0 pod / bị chặn mạng → mọi request bị từ chối, rồi khôi phục
	bash scripts/gd4.sh failclosed
gd4-report:    ## evidence/D4_authz.csv, evidence/D5_delegation.csv + tái dựng chuỗi gọi
	bash scripts/gd4.sh report
# ---- GĐ5: khóa, secret và audit (Track H: Vault JWT-SVID, envelope AES-256-GCM + KEK Transit, DB động, audit)
gd5-platform:  ## Chứng chỉ PostgreSQL (pki_int), CSDL shop + vault_admin, vault/setup.sh (Transit/JWT/database/audit), Loki/Grafana
	bash scripts/gd5.sh platform
gd5-deploy:    ## Registry v4 + 5 service (envelope, DB động, chuỗi băm audit) — image ghim digest
	bash scripts/gd5.sh deploy
gd5-verify:    ## Luồng dương: thanh toán mã hóa phong bì, user DB động, report qua view → docs/GD5/evidence/
	bash scripts/gd5.sh verify
gd5-tests:     ## AT-12: report-svc/service khác không wrap/unwrap được payments-kek; quyền DB tối thiểu
	bash scripts/gd5.sh keys
gd5-tamper:    ## AT-12b: superuser DB sửa ciphertext/wDEK/tenant → không giải được; khôi phục
	bash scripts/gd5.sh tamper
gd5-dbcreds:   ## Credential DB động: thu hồi lease payment-svc, service tự xin lại
	bash scripts/gd5.sh dbcreds
rotate-kek:    ## Xoay payments-kek: rotate → Job rewrap (payment-svc) → retire phiên bản cũ (kèm kiểm thử trước/sau)
	bash scripts/gd5.sh rotate-kek
gd5-audit:     ## Log từ Loki: kiểm chuỗi băm SHA-256 + điểm neo Ed25519, đối chiếu Vault audit, thử sửa/xóa/chèn
	bash scripts/gd5.sh audit
gd5-secrets:   ## AT-14: gitleaks repo/lịch sử/image + kiểm kê Secret pod (so với P0)
	bash scripts/gd5.sh secrets
gd5-disk:      ## CHK-EBS: đĩa node không chứa khóa CA Root/pki_int/SPIRE, unseal key, token Vault
	bash scripts/gd5.sh disk
gd5-dashboard: ## Dashboard Grafana (JSON trong repo) → ConfigMap; kiểm mọi panel có dữ liệu qua Grafana API
	bash scripts/gd5.sh dashboard
gd5-report:    ## evidence/D6_key_use.csv + docs/GD5/evidence/summary-*.txt
	bash scripts/gd5.sh report
gd6-attacks:   ## AT-01…AT-15 + diễn tập thu hồi/xoay vòng/SPIRE ngừng (pytest tests/) → evidence/D7_attacks.csv
	bash scripts/gd6.sh attacks
gd6-bench:     ## k6: P0 / mTLS / mTLS+JWT+OPA / đầy đủ+ủy quyền, 3 lần × 60 s ở 20 req/s → docs/GD6/evidence/raw/
	bash scripts/gd6.sh bench
gd6-cold:      ## Cold start Knative có / không SVID (8 lần mỗi biến thể)
	bash scripts/gd6.sh cold
gd6-report:    ## evidence/D8_perf.csv + biểu đồ p50/p95/p99, cold start, dòng thời gian AT-13
	bash scripts/gd6.sh report
gd6-down:      ## Dọn pod/ksvc/namespace benchmark và pod thử GĐ6
	bash scripts/gd6.sh down
gd7-pqc:       ## Track J (rút gọn): bắt tay TLS 1.3 trustkit theo nhóm (X25519 / P-256 / X25519MLKEM768…) trong image payment-svc, Docker cục bộ
	bash scripts/gd7.sh pqc
gd7-d1:        ## evidence/D1_service_ontology.csv (service ≠ instance ≠ host, suy từ D2)
	bash scripts/gd7.sh d1
gd7-d9:        ## evidence/D9_pqc.csv + docs/GD7/evidence/pqc-summary.txt
	bash scripts/gd7.sh d9
gd7-trace:     ## Kiểm ma trận truy vết docs/GD7/traceability.csv với evidence/ (+ CHK-NOIP) → docs/GD7/evidence/trace-check.txt
	bash scripts/gd7.sh trace
gd7:           ## Toàn bộ GĐ7: pqc + d1 + d9 + trace (không cần bật lab)
	bash scripts/gd7.sh all
# ---- GĐ8: kịch bản demo (docs/GD8/demo-script.md)
gd8-preflight: ## Kiểm tra cụm trước buổi demo (node, Vault unseal, SPIRE, OPA, Keycloak, pod demo) → docs/GD8/evidence/
	bash scripts/gd8.sh preflight
gd8-scene:     ## Chạy một cảnh demo: make gd8-scene N=1…11 [ARGS=cold] → docs/GD8/evidence/demo-<TS>/sceneN.txt
	bash scripts/gd8.sh scene $(N) $(ARGS)
gd8-demo:      ## Chạy cả 11 cảnh, dừng chờ Enter giữa các cảnh (GD8_NOPAUSE=1 để chạy liền)
	bash scripts/gd8.sh all
gd8-offline:   ## Dự phòng không cần cụm: make gd8-offline [N=1…10] (không N = tổng kết cảnh 11)
	bash scripts/gd8.sh offline $(N)
gd8-grafana:   ## Đường hầm SSH tới Grafana → http://localhost:3000
	bash scripts/gd8.sh grafana
gd8-clean:     ## Dọn pod demo (rogue/gd3-attacker, edge/gd4-user)
	bash scripts/gd8.sh clean
realm-export:  ## Export realm nt2205 đang chạy → keycloak/realm-nt2205.export.json (đã xóa secret/credential/khóa)
	bash keycloak/realm.sh export
test:          ## opa test + opa check + manifest policy + pytest trustkit (image Linux)
	bash scripts/gd4.sh test
