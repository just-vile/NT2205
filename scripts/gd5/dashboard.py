"""Sinh dashboard Grafana GĐ5 → platform/observability/dashboards/nt2205-gd5.json (chạy lại khi sửa).

    python scripts/gd5/dashboard.py

Nguồn: Loki (log JSON của 5 service, đã nối chuỗi băm) + audit device của Vault. Không có panel nào hiển thị
token, mật khẩu, DEK (log không chứa chúng). Biến $service lọc theo service.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "platform/observability/dashboards/nt2205-gd5.json"
DS = {"type": "loki", "uid": "loki"}
APP = '{namespace=~"shop|edge|security", container="app", app=~"$service"}'
VAULT = '{namespace="security", container="vault"}'
_id = 0


def pid():
    global _id
    _id += 1
    return _id


def q(expr, legend="", instant=False, ref="A"):
    return {"refId": ref, "datasource": DS, "expr": expr, "legendFormat": legend, "queryType": "instant" if instant else "range"}


def stat(title, expr, x, y, w=4, color="blue", desc="", thresholds=None):
    return {"id": pid(), "type": "stat", "title": title, "description": desc, "datasource": DS,
            "gridPos": {"x": x, "y": y, "w": w, "h": 4}, "targets": [q(expr, instant=True)],
            "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "background", "graphMode": "none"},
            "fieldConfig": {"defaults": {"unit": "short", "color": {"mode": "fixed", "fixedColor": color},
                                         **({"thresholds": thresholds} if thresholds else {})}, "overrides": []}}


def ts(title, targets, x, y, w=12, h=8, desc="", stack=True):
    return {"id": pid(), "type": "timeseries", "title": title, "description": desc, "datasource": DS,
            "gridPos": {"x": x, "y": y, "w": w, "h": h}, "targets": targets,
            "fieldConfig": {"defaults": {"custom": {"drawStyle": "bars", "fillOpacity": 70,
                                                    "stacking": {"mode": "normal" if stack else "none"}},
                                         "unit": "short"}, "overrides": []},
            "options": {"legend": {"displayMode": "table", "placement": "right", "calcs": ["sum"]}}}


def table(title, expr, x, y, w=12, h=8, desc="", rename=None):
    return {"id": pid(), "type": "table", "title": title, "description": desc, "datasource": DS,
            "gridPos": {"x": x, "y": y, "w": w, "h": h}, "targets": [q(expr, instant=True)],
            "transformations": [{"id": "labelsToFields", "options": {"mode": "columns"}},
                                {"id": "organize", "options": {"excludeByName": {"Time": True},
                                                               "renameByName": rename or {"Value": "số lần"}}}],
            "options": {"showHeader": True, "sortBy": [{"displayName": "số lần", "desc": True}]}}


def logs(title, expr, x, y, w=12, h=9, desc=""):
    return {"id": pid(), "type": "logs", "title": title, "description": desc, "datasource": DS,
            "gridPos": {"x": x, "y": y, "w": w, "h": h}, "targets": [q(expr)],
            "options": {"showTime": True, "wrapLogMessage": True, "sortOrder": "Descending", "enableLogDetails": True}}


def row(title, y):
    return {"id": pid(), "type": "row", "title": title, "collapsed": False, "gridPos": {"x": 0, "y": y, "w": 24, "h": 1},
            "panels": []}


def ev(name, extra=""):
    # trustkit.events ghi JSON dạng `"event": "x"` (có dấu cách): lọc thô theo tên rồi lọc chính xác sau | json
    return f'{APP} |= `{name}` | json | event=`{name}`{extra}'


panels = [
    row("Tổng quan (trong khoảng thời gian đang chọn)", 0),
    stat("PEP từ chối (authz deny)", f'sum(count_over_time({ev("authz", " | decision=`deny`")} [$__range]))', 0, 1,
         color="red", desc="Quyết định OPA = Deny (D4), gồm AT-08 report-svc → payment-svc"),
    stat("Vault từ chối (403)", f'sum(count_over_time({VAULT} |= `permission denied` [$__range]))', 4, 1, color="red",
         desc="Audit device của Vault: request bị policy từ chối (AT-12: report-svc gọi payments-kek)"),
    stat("Dùng KEK (wrap/unwrap/rewrap)", f'sum(count_over_time({ev("key_use", " | decision=`allow`")} [$__range]))', 8, 1,
         color="green", desc="Sự kiện key_use của payment-svc (D6)"),
    stat("Credential DB đã cấp", f'sum(count_over_time({ev("db_credential")} [$__range]))', 12, 1, color="purple",
         desc="User PostgreSQL động (Vault database/creds/*), lease ≤ 15 phút"),
    stat("Điểm neo audit đã ký", f'sum(count_over_time({{audit="anchor"}} [$__range]))', 16, 1, color="green",
         desc="Ed25519 (Transit audit-anchor-<service>) trên đầu chuỗi băm"),
    stat("Lỗi điểm neo", f'sum(count_over_time({ev("audit_anchor_error")} [$__range])) or vector(0)', 20, 1,
         color="orange", desc="Vault không ký được (sealed / mạng) — chuỗi vẫn nối, neo ở chu kỳ sau"),

    row("Danh tính → quyết định (SPIFFE ID bên gọi, lý do, policy_version)", 5),
    ts("Quyết định phân quyền (PEP → OPA)",
       [q(f'sum by (decision) (count_over_time({ev("authz")} [$__interval]))', "{{decision}}")], 0, 6),
    table("Từ chối theo SPIFFE ID bên gọi / lý do / policy_version",
          f'sum by (service, caller, reason, policy_version) (count_over_time({ev("authz", " | decision=`deny`")} [$__range]))',
          12, 6, desc="AT-08: caller = report-svc, reason = caller_not_permitted, policy_version 1.0.0"),
    table("Từ chối xác thực / ủy quyền theo lý do",
          f'sum by (service, event, reason) (count_over_time({APP} |~ `authn|delegation|token` | json | event=~`authn|delegation|token` | decision=`deny` [$__range]))',
          0, 14),
    logs("Sự kiện từ chối gần nhất",
         f'{APP} | json | decision=`deny` | line_format `{{{{.service}}}} {{{{.event}}}} {{{{.reason}}}} caller={{{{.caller}}}} pv={{{{.policy_version}}}} trace={{{{.trace_id}}}}`',
         12, 14, h=8),

    row("Khóa (payments-kek) và Vault", 22),
    ts("Dùng KEK theo thao tác / phiên bản",
       [q(f'sum by (op, key_version, decision) (count_over_time({ev("key_use")} [$__interval]))',
          "{{op}} v{{key_version}} {{decision}}")], 0, 23),
    table("Vault: request bị từ chối theo role / đường dẫn",
          f'sum by (auth_metadata_role, request_path, request_operation) (count_over_time({VAULT} |= `permission denied` | json [$__range]))',
          12, 23, desc="Nguồn: audit device Vault (giá trị nhạy cảm đã HMAC). role = role JWT (= service)",
          rename={"Value": "số lần", "auth_metadata_role": "role (SPIFFE)", "request_path": "đường dẫn",
                  "request_operation": "thao tác"}),
    table("Vault: request theo role và đường dẫn (mọi kết quả)",
          f'sum by (auth_metadata_role, request_path) (count_over_time({VAULT} |= `"type":"response"` | json | auth_metadata_role!=`` [$__range]))',
          0, 31, rename={"Value": "số lần", "auth_metadata_role": "role", "request_path": "đường dẫn"}),
    logs("Xoay KEK (rotate / rewrap)",
         f'{APP} |~ `kek_rewrap|rewrap` | json | event=~`kek_rewrap_start|kek_rewrap_done` or op=`rewrap` | line_format `{{{{.event}}}} {{{{.op}}}} {{{{.payment_id}}}} v{{{{.from_version}}}}→v{{{{.key_version}}}} {{{{.reason}}}}`',
         12, 31, h=8),

    row("Credential DB động", 39),
    table("User PostgreSQL động đã cấp (Vault database/creds)",
          f'sum by (service, username, lease_ttl_s, effective_ttl_s, reason) (count_over_time({ev("db_credential")} [$__range]))',
          0, 40, w=16, rename={"Value": "lần", "lease_ttl_s": "lease (s)", "effective_ttl_s": "hiệu lực (s)"}),
    stat("Lỗi kết nối DB (xin lại credential)", f'sum(count_over_time({ev("db_error")} [$__range])) or vector(0)',
         16, 40, w=8, color="orange", desc="Lease bị thu hồi sớm → service xin credential mới và chạy lại"),

    row("Audit chống sửa (chuỗi băm SHA-256 + điểm neo Ed25519)", 48),
    table("Điểm neo mới nhất theo service (seq đã neo)",
          'max by (service, key_name) (max_over_time({audit="anchor"} | json | unwrap anchor_seq [$__range]))',
          0, 49, w=10, rename={"Value": "seq đã neo"}),
    ts("Số bản ghi audit mỗi phút theo service",
       [q(f'sum by (app) (count_over_time({APP} |= `"prev_hash"` [$__interval]))', "{{app}}")], 10, 49, w=14),
    logs("Điểm neo (luồng audit=anchor)",
         '{audit="anchor"} | json | line_format `{{.service}} seq≤{{.anchor_seq}} {{.key_name}} v{{.key_version}} boot={{.boot_id}} hash={{.anchor_hash}}`',
         0, 57, w=24, h=8),
]

dash = {
    "uid": "nt2205-gd5", "title": "NT2205 — Khóa, secret và audit (GĐ5)", "tags": ["nt2205", "gd5", "track-h"],
    "timezone": "browser", "schemaVersion": 39, "version": 1, "editable": False, "refresh": "30s",
    "time": {"from": "now-6h", "to": "now"},
    "templating": {"list": [{"name": "service", "label": "service", "type": "custom", "multi": True, "includeAll": True,
                             "query": "order-svc,payment-svc,report-svc,sts,gateway", "allValue": ".+",
                             "current": {"text": "All", "value": "$__all"}}]},
    "annotations": {"list": [{"name": "Xoay KEK", "datasource": DS, "enable": True, "iconColor": "orange",
                              "expr": f'{APP} |= `kek_rewrap_done` | json | event=`kek_rewrap_done`', "titleFormat": "rewrap xong"}]},
    "panels": panels,
}
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps(dash, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
print(f"{OUT.relative_to(ROOT)}: {len(panels)} panel")
