variable "project" {
  description = "Giá trị tag project; script lab-up/lab-down lọc EC2 theo tag này."
  type        = string
  default     = "nt2205"
}

variable "region" {
  description = "AWS region của lab."
  type        = string
  default     = "ap-southeast-2"
}

variable "availability_zone" {
  description = "AZ duy nhất của lab; phải có cả c7i-flex.large và m7i-flex.large."
  type        = string
  default     = "ap-southeast-2a"
}

variable "vpc_cidr" {
  type    = string
  default = "10.20.0.0/16"
}

variable "public_subnet_cidr" {
  type    = string
  default = "10.20.1.0/24"
}

variable "admin_cidrs" {
  description = "IP công khai của laptop điều khiển, mỗi phần tử dạng a.b.c.d/32. Chỉ các /32 này được SSH (22/tcp). Là danh sách vì laptop đi qua Cloudflare WARP có vài IP egress."
  type        = list(string)

  validation {
    condition     = length(var.admin_cidrs) > 0 && alltrue([for c in var.admin_cidrs : can(cidrhost(c, 0)) && endswith(c, "/32")])
    error_message = "admin_cidrs phải là danh sách không rỗng các địa chỉ /32 (ví dụ [\"203.0.113.7/32\"])."
  }
}

variable "ssh_public_key_path" {
  description = "Đường dẫn khóa công khai SSH trên laptop (khóa bí mật không bao giờ vào repo)."
  type        = string
  default     = "~/.ssh/nt2205-lab.pub"
}

variable "nodes" {
  description = "Ba máy của lab: tên -> loại instance, dung lượng EBS gp3, IP riêng cố định, vai trò."
  type = map(object({
    instance_type = string
    volume_gb     = number
    private_ip    = string
    role          = string
  }))
  default = {
    "cp-01" = { instance_type = "c7i-flex.large", volume_gb = 30, private_ip = "10.20.1.10", role = "control-plane" }
    "wk-01" = { instance_type = "m7i-flex.large", volume_gb = 40, private_ip = "10.20.1.21", role = "worker-app" }
    "wk-02" = { instance_type = "m7i-flex.large", volume_gb = 40, private_ip = "10.20.1.22", role = "worker-security" }
  }
}

variable "budget_email" {
  description = "Email nhận cảnh báo AWS Budgets (50 và 100 USD). Để trống thì không tạo budget (cần quyền budgets:*)."
  type        = string
  default     = ""
}

variable "enable_eice" {
  description = "Tạo EC2 Instance Connect Endpoint để SSH không phụ thuộc IP nguồn (miễn phí, xác thực IAM). Lần đầu cần quyền iam:CreateServiceLinkedRole mà IAM user terraform hiện chưa có."
  type        = bool
  default     = false
}
