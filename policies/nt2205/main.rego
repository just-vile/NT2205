# Quyết định mặc định của OPA (`POST /`, đường dẫn /system/main).
#
# Chart opa-kube-mgmt bật authz (--authorization=basic): chỉ token của kube-mgmt được đọc/ghi /v1/policies,
# /v1/data; người không có token chỉ gọi được quyết định mặc định `POST /` (và /health). PEP vì vậy hỏi
# qua `POST /` với body = input, nhận về đúng object `decision` — không pod nào trong cụm (kể cả `rogue`)
# sửa được policy hay data (05-architecture §6).
package system

import rego.v1

main := data.nt2205.authz.decision
