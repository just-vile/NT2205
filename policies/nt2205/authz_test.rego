# opa test policies/ — ma trận quyền (identities.md §3), lý do từ chối, ủy quyền RFC 8693, đầu vào xấu.
package nt2205.authz_test

import rego.v1

import data.nt2205.authz

order := "spiffe://nt2205.lab/ns/shop/sa/order-svc"

payment := "spiffe://nt2205.lab/ns/shop/sa/payment-svc"

report := "spiffe://nt2205.lab/ns/shop/sa/report-svc"

sts := "spiffe://nt2205.lab/ns/security/sa/sts"

gateway := "spiffe://nt2205.lab/ns/edge/sa/gateway"

delegated(scopes) := {"kind": "delegation", "verified": true, "scopes": scopes}

user_tok(scopes) := {"kind": "user", "verified": true, "scopes": scopes}

pay_create := {
	"caller_spiffe_id": order,
	"subject": "u-alice",
	"actor": order,
	"resource": {"service": "payment-svc", "type": "payments", "id": null, "owner_tenant": null},
	"action": "create",
	"tenant": "t-alpha",
	"context": {"authn": "mtls+httpsig", "token": delegated(["payments:create"])},
}

d(inp) := r if {
	r := authz.decision with input as inp
}

# ------------------------------------------------------------------------------------------- cho phép
test_order_creates_payment_with_delegation if {
	r := d(pay_create)
	r.allow == true
	r.reason == "ok"
	r.rule == "P4"
	r.policy_version == authz.policy_version
}

test_order_reads_payment_same_tenant if {
	inp := json.patch(pay_create, [
		{"op": "replace", "path": "/action", "value": "read"},
		{"op": "replace", "path": "/resource/id", "value": "p-1"},
		{"op": "replace", "path": "/resource/owner_tenant", "value": "t-alpha"},
		{"op": "replace", "path": "/context/token/scopes", "value": ["payments:read"]},
	])
	d(inp).allow == true
}

test_gateway_creates_order_with_user_token if {
	r := d({
		"caller_spiffe_id": gateway, "subject": "u-alice", "actor": null, "tenant": "t-alpha",
		"resource": {"service": "order-svc", "type": "orders"}, "action": "create",
		"context": {"token": user_tok(["openid", "orders:create"])},
	})
	r.allow == true
	r.rule == "P1"
}

test_gateway_route_forward_for_order if {
	d({
		"caller_spiffe_id": order, "resource": {"service": "gateway", "type": "route", "id": "/payments"},
		"action": "forward",
	}).allow == true
}

test_payment_reads_sts_jwks if {
	d({"caller_spiffe_id": payment, "resource": {"service": "sts", "type": "jwks"}, "action": "read"}).allow == true
}

exchange_input(audience, scopes, subject_scopes) := {
	"caller_spiffe_id": order, "subject": "u-alice", "actor": null, "tenant": "t-alpha",
	"resource": {"service": "sts", "type": "token"}, "action": "exchange",
	"context": {
		"token": user_tok(subject_scopes),
		"exchange": {"audience": audience, "scopes": scopes, "subject_scopes": subject_scopes},
	},
}

test_exchange_narrowed_scope if {
	r := d(exchange_input(payment, ["payments:create"], ["openid", "orders:create", "payments:create", "payments:read"]))
	r.allow == true
	r.granted_scopes == ["payments:create"]
	r.rule == "P7"
}

# ------------------------------------------------------------------------------------- AT-08 và ma trận
test_at08_report_svc_post_payments_denied if {
	inp := json.patch(pay_create, [
		{"op": "replace", "path": "/caller_spiffe_id", "value": report},
		{"op": "replace", "path": "/actor", "value": report},
	])
	r := d(inp)
	r.allow == false
	r.reason == "caller_not_permitted"
	r.policy_version == authz.policy_version
}

# Mọi cặp (caller, payments:create) trừ order-svc đều bị từ chối, kể cả khi có token ủy quyền hợp lệ.
test_only_order_svc_may_create_payments if {
	every caller in [payment, report, sts, gateway] {
		inp := json.patch(pay_create, [
			{"op": "replace", "path": "/caller_spiffe_id", "value": caller},
			{"op": "replace", "path": "/actor", "value": caller},
		])
		d(inp).reason == "caller_not_permitted"
	}
}

test_report_svc_has_no_business_permission if {
	every svc_type in [["payment-svc", "payments"], ["order-svc", "orders"], ["sts", "token"], ["sts", "jwks"]] {
		every action in ["create", "read", "exchange"] {
			not d({
				"caller_spiffe_id": report, "subject": "u", "actor": report, "tenant": "t",
				"resource": {"service": svc_type[0], "type": svc_type[1]}, "action": action,
				"context": {"token": delegated(["payments:create", "payments:read"])},
			}).allow
		}
	}
}

test_gateway_cannot_call_payment_directly if {
	inp := json.patch(pay_create, [{"op": "replace", "path": "/caller_spiffe_id", "value": gateway}])
	d(inp).reason == "caller_not_permitted"
}

test_unknown_caller if {
	inp := json.patch(pay_create, [{"op": "replace", "path": "/caller_spiffe_id", "value": "spiffe://nt2205.lab/ns/rogue/sa/default"}])
	d(inp).reason == "caller_unknown"
}

test_exact_id_no_prefix if {
	every caller in [
		"spiffe://nt2205.lab/ns/shop/sa/order-svc/extra",
		"spiffe://nt2205.lab/ns/shop/sa/order-svc-v2",
		"spiffe://evil.lab/ns/shop/sa/order-svc",
		"SPIFFE://nt2205.lab/ns/shop/sa/order-svc",
	] {
		inp := json.patch(pay_create, [
			{"op": "replace", "path": "/caller_spiffe_id", "value": caller},
			{"op": "replace", "path": "/actor", "value": caller},
		])
		d(inp).reason == "caller_unknown"
	}
}

test_route_forward_only_payments_prefix if {
	d({
		"caller_spiffe_id": order, "resource": {"service": "gateway", "type": "route", "id": "/reports"},
		"action": "forward",
	}).reason == "caller_not_permitted"
}

# ----------------------------------------------------------------------- token ủy quyền ở payment-svc
test_at10_forwarded_user_token_not_delegation if {
	inp := json.patch(pay_create, [
		{"op": "replace", "path": "/actor", "value": null},
		{"op": "replace", "path": "/context/token", "value": user_tok(["payments:create"])},
	])
	d(inp).reason == "token_required"
}

test_no_token if {
	inp := json.patch(pay_create, [{"op": "remove", "path": "/context/token"}])
	d(inp).reason == "token_required"
}

test_token_not_verified if {
	inp := json.patch(pay_create, [{"op": "replace", "path": "/context/token/verified", "value": false}])
	d(inp).reason == "token_unverified"
}

test_verified_flag_must_be_boolean_true if {
	inp := json.patch(pay_create, [{"op": "replace", "path": "/context/token/verified", "value": "true"}])
	d(inp).reason == "token_unverified"
}

test_actor_must_equal_authenticated_caller if {
	inp := json.patch(pay_create, [{"op": "replace", "path": "/actor", "value": report}])
	d(inp).reason == "actor_mismatch"
}

test_actor_missing if {
	inp := json.patch(pay_create, [{"op": "remove", "path": "/actor"}])
	d(inp).reason == "actor_mismatch"
}

test_scope_insufficient if {
	inp := json.patch(pay_create, [{"op": "replace", "path": "/context/token/scopes", "value": ["payments:read"]}])
	d(inp).reason == "scope_insufficient"
}

test_subject_missing if {
	inp := json.patch(pay_create, [{"op": "replace", "path": "/subject", "value": ""}])
	d(inp).reason == "subject_missing"
}

test_subject_absent if {
	inp := json.patch(pay_create, [{"op": "remove", "path": "/subject"}])
	d(inp).reason == "subject_missing"
}

test_tenant_missing if {
	inp := json.patch(pay_create, [{"op": "remove", "path": "/tenant"}])
	d(inp).reason == "tenant_missing"
}

test_cross_tenant_read_denied if {
	inp := json.patch(pay_create, [
		{"op": "replace", "path": "/action", "value": "read"},
		{"op": "replace", "path": "/resource/owner_tenant", "value": "t-beta"},
		{"op": "replace", "path": "/context/token/scopes", "value": ["payments:read"]},
	])
	d(inp).reason == "tenant_mismatch"
}

test_user_token_with_actor_rejected_at_order_svc if {
	r := d({
		"caller_spiffe_id": gateway, "subject": "u-alice", "actor": order, "tenant": "t-alpha",
		"resource": {"service": "order-svc", "type": "orders"}, "action": "create",
		"context": {"token": user_tok(["orders:create"])},
	})
	r.reason == "actor_unexpected"
}

test_order_needs_user_scope if {
	d({
		"caller_spiffe_id": gateway, "subject": "u-carol", "actor": null, "tenant": "t-alpha",
		"resource": {"service": "order-svc", "type": "orders"}, "action": "create",
		"context": {"token": user_tok(["reports:read"])},
	}).reason == "scope_insufficient"
}

# --------------------------------------------------------------------------- AT-11 ở bảng ủy quyền
test_at11_wider_scope_than_subject if {
	r := d(exchange_input(payment, ["payments:create", "payments:read"], ["orders:create", "payments:create"]))
	r.allow == false
	r.reason == "exchange_scope_exceeds_subject"
	not r.granted_scopes
}

test_at11_scope_not_delegable if {
	r := d(exchange_input(payment, ["payments:refund"], ["payments:refund", "payments:create"]))
	r.reason == "exchange_scope_not_delegable"
}

test_at11_wrong_audience if {
	every aud in [report, sts, gateway, order] {
		d(exchange_input(aud, ["payments:create"], ["payments:create"])).reason == "exchange_target_not_allowed"
	}
}

test_at11_unknown_audience if {
	d(exchange_input("spiffe://nt2205.lab/ns/shop/sa/payment-svc-v2", ["payments:create"], ["payments:create"])).reason == "exchange_audience_invalid"
}

test_exchange_empty_scope if {
	d(exchange_input(payment, [], ["payments:create"])).reason == "exchange_scope_empty"
}

test_only_order_svc_may_exchange if {
	every caller in [payment, report, gateway] {
		inp := json.patch(exchange_input(payment, ["payments:create"], ["payments:create"]), [{"op": "replace", "path": "/caller_spiffe_id", "value": caller}])
		d(inp).reason == "caller_not_permitted"
	}
}

# ------------------------------------------------------------------------------------- đầu vào xấu
test_empty_input_denied if {
	r := authz.decision with input as {}
	r.allow == false
	r.reason == "input_invalid"
}

test_missing_resource_denied if {
	d({"caller_spiffe_id": order, "action": "create"}).reason == "input_invalid"
}

test_non_string_caller_denied if {
	inp := json.patch(pay_create, [{"op": "replace", "path": "/caller_spiffe_id", "value": ["x"]}])
	d(inp).reason == "input_invalid"
}

test_wrong_action_denied if {
	inp := json.patch(pay_create, [{"op": "replace", "path": "/action", "value": "delete"}])
	d(inp).reason == "caller_not_permitted"
}

# Mọi quyết định đều có đủ trường cho log D4.
test_decision_shape if {
	every inp in [{}, pay_create, json.patch(pay_create, [{"op": "replace", "path": "/caller_spiffe_id", "value": report}])] {
		r := d(inp)
		is_boolean(r.allow)
		is_string(r.reason)
		r.policy_version == authz.policy_version
	}
}

# Quyết định mặc định của OPA (POST /) trả đúng object decision.
test_system_main_is_decision if {
	r := data.system.main with input as pay_create
	r.allow == true
	r.rule == "P4"
}
