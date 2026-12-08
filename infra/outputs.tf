output "vpc_id" {
  value = aws_vpc.lab.id
}

output "security_group_id" {
  value = aws_security_group.lab_nodes.id
}

output "ami" {
  description = "AMI Ubuntu 24.04 đã dùng (ghi vào versions.lock)."
  value       = { id = data.aws_ami.ubuntu_noble.id, name = data.aws_ami.ubuntu_noble.name }
}

output "nodes" {
  description = "Thông tin 3 máy. public_ip thay đổi sau mỗi lần stop/start (không dùng Elastic IP)."
  value = {
    for k, i in aws_instance.node : k => {
      id            = i.id
      instance_type = i.instance_type
      private_ip    = i.private_ip
      public_ip     = i.public_ip
      role          = i.tags["role"]
    }
  }
}

output "eice_id" {
  description = "EC2 Instance Connect Endpoint (null nếu enable_eice = false)."
  value       = try(aws_ec2_instance_connect_endpoint.lab[0].id, null)
}
