terraform {
  required_version = ">= 1.6.0"

  # State local trên laptop (terraform.tfstate), bị .gitignore chặn.
  # Không dùng backend từ xa theo kế hoạch "hạ tầng tối giản".

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      project    = var.project
      managed-by = "terraform"
      phase      = "GD0"
    }
  }
}
