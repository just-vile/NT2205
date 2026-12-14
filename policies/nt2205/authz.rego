# nt2205.authz — PDP cho mọi request nghiệp vụ (Track E, GĐ4). Nạp vào OPA qua ConfigMap (kube-mgmt).
#
# PEP trong từng service (services/trustkit/trustkit/pep.py) gửi, SAU khi đã xác thực bên gọi:
#   {
#     "caller_spiffe_id": "<SPIFFE ID đã xác thực: mTLS hoặc chữ ký RFC 9421>",
#     "subject":  "<sub người dùng, từ token Keycloak hoặc token ủy quyền>" | null,
#     "actor":    "<act.sub của token ủy quyền>" | null,
#     "resource": {"service": "<service nhận>", "type": "<loại>", "id": <id|null>, "owner_tenant": <tenant|null>},
#     "action":   "<create|read|forward|exchange>",
#     "tenant":   "<tenant của người dùng>" | null,
#     "context":  {"authn": "...", "trace_id": "...",
#                  "token": {"kind": "none|user|delegation", "verified": bool, "scopes": [...]},
#                  "exchange": {"audience": "<SPIFFE ID>", "scopes": [...], "subject_scopes": [...]}}   # chỉ ở STS
#   }
# và nhận {"allow", "reason", "policy_version", "rule"[, "granted_scopes"]}.
#
# Nguyên tắc: mặc định từ chối; mọi quyền phải có một dòng trong `permissions`; lý do từ chối là lỗi ĐẦU TIÊN
# theo thứ tự trong `checks` (ổn định, ghi vào log D4). Policy chỉ dựa vào SPIFFE ID, không dựa vào IP,
# namespace hay node (I1). Ma trận lấy từ docs/GD0/identities.md §3.
#
# Đổi bất kỳ quy tắc nào → tăng policy_version và cập nhật policies/manifest.json (make test kiểm tra).
package nt2205.authz

import rego.v1

policy_version := "1.0.0"

# Danh tính đã chốt (platform/identities/registry.yaml). Không có wildcard hay prefix.
ids := {
	"order-svc": "spiffe://nt2205.lab/ns/shop/sa/order-svc",
	"payment-svc": "spiffe://nt2205.lab/ns/shop/sa/payment-svc",
	"report-svc": "spiffe://nt2205.lab/ns/shop/sa/report-svc",
	"sts": "spiffe://nt2205.lab/ns/security/sa/sts",
	"gateway": "spiffe://nt2205.lab/ns/edge/sa/gateway",
}

# Ma trận quyền. token: none | user (token Keycloak, đã kiểm ở PEP) | delegation (token STS, đã kiểm ở PEP).
# scope: scope bắt buộc trong token. report-svc và payment-svc (với tư cách bên gọi) không có quyền nghiệp vụ nào.
permissions := [
	# gateway (client bên ngoài + token Keycloak của người dùng) → order-svc / report-svc
	{"rule": "P1", "caller": "gateway", "service": "order-svc", "type": "orders", "action": "create", "token": "user", "scope": "orders:create"},
	{"rule": "P2", "caller": "gateway", "service": "order-svc", "type": "orders", "action": "read", "token": "user", "scope": "orders:create"},
	{"rule": "P3", "caller": "gateway", "service": "report-svc", "type": "reports", "action": "read", "token": "user", "scope": "reports:read"},
	# order-svc → payment-svc: chỉ thay mặt người dùng, bằng token ủy quyền của STS (Track F)
	{"rule": "P4", "caller": "order-svc", "service": "payment-svc", "type": "payments", "action": "create", "token": "delegation", "scope": "payments:create"},
	{"rule": "P5", "caller": "order-svc", "service": "payment-svc", "type": "payments", "action": "read", "token": "delegation", "scope": "payments:read"},
	# order-svc → gateway (đường Track D): gateway chỉ chuyển tiếp, payment-svc tự kiểm token ủy quyền
	{"rule": "P6", "caller": "order-svc", "service": "gateway", "type": "route", "id": "/payments", "action": "forward", "token": "none"},
	# order-svc → sts: đổi token (RFC 8693); subject_token Keycloak đã kiểm ở STS
	{"rule": "P7", "caller": "order-svc", "service": "sts", "type": "token", "action": "exchange", "token": "user"},
	# khóa công khai của STS (JWKS) cho bên kiểm token ủy quyền
	{"rule": "P8", "caller": "payment-svc", "service": "sts", "type": "jwks", "action": "read", "token": "none"},
	{"rule": "P9", "caller": "order-svc", "service": "sts", "type": "jwks", "action": "read", "token": "none"},
]

# Bảng ủy quyền cho STS: actor → audience → scope tối đa được phép ủy quyền.
delegations := {"order-svc": {"payment-svc": {"payments:create", "payments:read"}}}

# ---------------------------------------------------------------------------------------------------- dẫn xuất
ctx := object.get(input, "context", {})

token := object.get(ctx, "token", {})

token_kind := object.get(token, "kind", "none")

token_scopes := {s | some s in object.get(token, "scopes", [])}

resource := object.get(input, "resource", {})

actor := object.get(input, "actor", null)

tenant := object.get(input, "tenant", null)

caller_name := name if {
	some name, sid in ids
	sid == input.caller_spiffe_id
}

id_matches(p) if not p.id

id_matches(p) if p.id == object.get(resource, "id", null)

matching := [p |
	some p in permissions
	p.caller == caller_name
	p.service == resource.service
	p.type == resource.type
	p.action == input.action
	id_matches(p)
]

perm := matching[0] if count(matching) == 1

non_empty_string(x) if {
	is_string(x)
	x != ""
}

is_exchange if perm.action == "exchange"

exchange := object.get(ctx, "exchange", {})

audience_name := name if {
	some name, sid in ids
	sid == exchange.audience
}

requested_scopes := {s | some s in object.get(exchange, "scopes", [])}

subject_scopes := {s | some s in object.get(exchange, "subject_scopes", [])}

# --------------------------------------------------------------------------------------- điều kiện từ chối
# Trường có thể vắng luôn đọc qua object.get: `not f(input.x)` với input.x undefined KHÔNG cho true
# (OPA tách tham chiếu ra ngoài phép phủ định), tức là luật từ chối sẽ im lặng không kích hoạt.
default input_invalid := false

input_invalid if not non_empty_string(object.get(input, "caller_spiffe_id", null))

input_invalid if not non_empty_string(object.get(input, "action", null))

input_invalid if not non_empty_string(object.get(resource, "service", null))

input_invalid if not non_empty_string(object.get(resource, "type", null))

default caller_unknown := false

caller_unknown if not caller_name

default caller_not_permitted := false

caller_not_permitted if count(matching) == 0

default policy_ambiguous := false

policy_ambiguous if count(matching) > 1

default token_required := false

token_required if {
	perm.token != "none"
	token_kind != perm.token
}

default token_unverified := false

token_unverified if {
	perm.token != "none"
	object.get(token, "verified", false) != true
}

default subject_missing := false

subject_missing if {
	perm.token != "none"
	not non_empty_string(object.get(input, "subject", null))
}

default actor_mismatch := false

actor_mismatch if {
	perm.token == "delegation"
	actor != input.caller_spiffe_id
}

default actor_unexpected := false

actor_unexpected if {
	perm.token == "user"
	actor != null
}

default scope_insufficient := false

scope_insufficient if {
	perm.scope
	not perm.scope in token_scopes
}

default tenant_missing := false

tenant_missing if {
	perm.token != "none"
	not non_empty_string(tenant)
}

default tenant_mismatch := false

tenant_mismatch if {
	owner := object.get(resource, "owner_tenant", null)
	owner != null
	owner != tenant
}

default exchange_audience_invalid := false

exchange_audience_invalid if {
	is_exchange
	not audience_name
}

default exchange_target_not_allowed := false

exchange_target_not_allowed if {
	is_exchange
	not delegations[caller_name][audience_name]
}

default exchange_scope_empty := false

exchange_scope_empty if {
	is_exchange
	count(requested_scopes) == 0
}

default exchange_scope_not_delegable := false

exchange_scope_not_delegable if {
	is_exchange
	some s in requested_scopes
	not s in delegations[caller_name][audience_name]
}

default exchange_scope_exceeds_subject := false

exchange_scope_exceeds_subject if {
	is_exchange
	some s in requested_scopes
	not s in subject_scopes
}

# Thứ tự = thứ tự kiểm; lý do từ chối là phần tử đầu tiên thất bại.
checks := [
	["input_invalid", input_invalid],
	["caller_unknown", caller_unknown],
	["caller_not_permitted", caller_not_permitted],
	["policy_ambiguous", policy_ambiguous],
	["token_required", token_required],
	["token_unverified", token_unverified],
	["subject_missing", subject_missing],
	["actor_mismatch", actor_mismatch],
	["actor_unexpected", actor_unexpected],
	["scope_insufficient", scope_insufficient],
	["tenant_missing", tenant_missing],
	["tenant_mismatch", tenant_mismatch],
	["exchange_audience_invalid", exchange_audience_invalid],
	["exchange_target_not_allowed", exchange_target_not_allowed],
	["exchange_scope_empty", exchange_scope_empty],
	["exchange_scope_not_delegable", exchange_scope_not_delegable],
	["exchange_scope_exceeds_subject", exchange_scope_exceeds_subject],
]

failed := [c[0] | some c in checks; c[1]]

default allow := false

allow if count(failed) == 0

reason := failed[0] if count(failed) > 0

else := "ok"

rule := perm.rule if perm

else := null

base := {"allow": allow, "reason": reason, "policy_version": policy_version, "rule": rule}

decision := object.union(base, {"granted_scopes": sort([s | some s in requested_scopes])}) if {
	allow
	is_exchange
}

else := base
