#!/usr/bin/env bash
# Realm nt2205 dạng JSON export (GĐ4).
#   bash keycloak/realm.sh export   # export realm ĐANG CHẠY → keycloak/realm-nt2205.export.json (đã làm sạch)
#   bash keycloak/realm.sh check    # quét keycloak/*.json: không secret, credential, khóa riêng, chứng chỉ
#
# Nguồn để nạp là keycloak/realm-nt2205.json (viết tay, có placeholder ${NT2205_PW_*} thay cho mật khẩu).
# Bản export là bằng chứng cấu hình thực tế; mật khẩu admin chỉ đi qua stdin của kubectl exec.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
s() { ssh -F "$ROOT/infra/ssh_config" -o BatchMode=yes -o ConnectTimeout=15 cp-01 "$@"; }

check() {
  python -I -X utf8 - "$ROOT"/keycloak/*.json <<'PY'
import json, re, sys
bad = re.compile(r"-----BEGIN|\"(secret|privateKey|password|value)\"\s*:\s*\"(?!\$\{NT2205_PW_)[^\"]+\"|\*{10}")
rc = 0
for f in sys.argv[1:]:
    t = open(f, encoding="utf-8").read(); json.loads(t)
    hits = [m.group(0)[:60] for m in bad.finditer(t)]
    print(f"{f}: {'OK — không có bí mật' if not hits else 'CÓ BÍ MẬT: ' + str(hits[:5])}")
    rc |= bool(hits)
sys.exit(rc)
PY
}

case "${1:-}" in
  export)
    tar -czf - -C "$ROOT/keycloak" export.py -C "$ROOT/pki/certs" root-ca.crt | s 'rm -rf ~/kcx && mkdir -p ~/kcx && tar -xzf - -C ~/kcx'
    s 'set -e; export KUSER=$(kubectl -n security get secret keycloak-admin -o jsonpath={.data.username} | base64 -d)
       export KPW=$(kubectl -n security get secret keycloak-admin -o jsonpath={.data.password} | base64 -d)
       export ROOT_PEM="$(cat ~/kcx/root-ca.crt)"
       { python3 -c "import json,os; print(json.dumps({\"base\":\"https://keycloak-keycloakx-http.security.svc:8443\",\"username\":os.environ[\"KUSER\"],\"password\":os.environ[\"KPW\"],\"root_pem\":os.environ[\"ROOT_PEM\"]}))"; cat ~/kcx/export.py; } \
         | kubectl -n edge exec -i gd4-user -c app -- python -c "import sys;CFG_LINE=sys.stdin.readline();exec(compile(sys.stdin.read(),\"export.py\",\"exec\"))"
       rm -rf ~/kcx' > "$ROOT/keycloak/realm-nt2205.export.json"
    echo "keycloak/realm-nt2205.export.json ($(wc -c < "$ROOT/keycloak/realm-nt2205.export.json") byte)"
    check ;;
  check) check ;;
  *) sed -n '2,7p' "$0"; exit 2 ;;
esac
