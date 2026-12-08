# Bật/tắt lab trên Windows PowerShell khi không có bash/make.
#   powershell -File scripts\lab.ps1 up | down | status
param([ValidateSet('up','down','status')][string]$Action = 'status',
      [string]$Project = 'nt2205')

$env:AWS_PAGER = ''
$filters = @("Name=tag:project,Values=$Project",
             "Name=instance-state-name,Values=pending,running,stopping,stopped")

function Get-LabIds {
    (aws ec2 describe-instances --filters $filters `
        --query 'Reservations[].Instances[].InstanceId' --output text).Trim() -split '\s+' |
        Where-Object { $_ }
}

function Show-LabStatus {
    aws ec2 describe-instances --filters $filters `
        --query 'Reservations[].Instances[].[Tags[?Key==`Name`]|[0].Value,InstanceId,State.Name,PrivateIpAddress,PublicIpAddress]' `
        --output table
}

$ids = @(Get-LabIds)
switch ($Action) {
    'up' {
        if ($ids.Count -eq 0) { Write-Error "Không có EC2 tag project=$Project"; exit 1 }
        aws ec2 start-instances --instance-ids $ids --output text | Out-Null
        aws ec2 wait instance-running --instance-ids $ids
        Show-LabStatus
        Write-Output 'IP công khai đã đổi: chạy "bash scripts/lab.sh ssh-config" để cập nhật infra/ssh_config.'
    }
    'down' {
        if ($ids.Count -eq 0) { Write-Output 'Không có EC2 nào.'; exit 0 }
        aws ec2 stop-instances --instance-ids $ids --output text | Out-Null
        aws ec2 wait instance-stopped --instance-ids $ids
        Show-LabStatus
    }
    'status' { Show-LabStatus }
}
