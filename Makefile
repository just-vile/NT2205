# Lệnh hằng ngày: lab-up, lab-down, deploy, unseal, test  (kế hoạch, mục "Hạ tầng dưới dạng code")
# Windows không có make: dùng trực tiếp  bash scripts/lab.sh <lệnh>  hoặc  powershell -File scripts/lab.ps1 <lệnh>
SHELL := bash
TF    := terraform -chdir=infra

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

deploy:        ## (GĐ1) helm install Knative, SPIRE, Vault, Keycloak, PostgreSQL, OPA, Loki/Grafana
	@echo "Chưa hiện thực — GĐ1"; exit 1
unseal:        ## (GĐ1) unseal Vault bằng 3/5 mảnh Shamir từ laptop
	@echo "Chưa hiện thực — GĐ1"; exit 1
test:          ## (GĐ3+) pytest + opa test
	@echo "Chưa hiện thực — GĐ3"; exit 1
