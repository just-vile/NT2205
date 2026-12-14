# Chạy TRONG vault-0 (sh -s), dòng đầu stdin là JWT (projected SA token). Không cần token Vault nào khác.
# Đăng nhập role spire-server rồi thử các thao tác ngoài phạm vi policy spire-upstream: tất cả phải 403.
read -r JWT
if ! vault write -format=json auth/kubernetes/login role=spire-server jwt="$JWT" > /tmp/login.json 2>/tmp/login.err; then
  echo "  login bị từ chối: $(grep -oE 'Code: [0-9]+' /tmp/login.err | head -1) $(grep -oE '\* .*' /tmp/login.err | head -1)"
  rm -f /tmp/login.json /tmp/login.err; exit 0
fi
VAULT_TOKEN=$(sed -n 's/.*"client_token": "\([^"]*\)".*/\1/p' /tmp/login.json | head -1); export VAULT_TOKEN
printf '  login OK: policies=%s ttl=%ss renewable=%s sa=%s/%s\n' \
  "$(tr -d '\n ' < /tmp/login.json | grep -o '"token_policies":\[[^]]*\]' | cut -d: -f2)" \
  "$(tr -d '\n ' < /tmp/login.json | grep -o '"lease_duration":[0-9]*' | tail -1 | cut -d: -f2)" \
  "$(tr -d '\n ' < /tmp/login.json | grep -o '"renewable":[a-z]*' | tail -1 | cut -d: -f2)" \
  "$(tr -d '\n ' < /tmp/login.json | grep -o '"service_account_namespace":"[^"]*"' | cut -d'"' -f4)" \
  "$(tr -d '\n ' < /tmp/login.json | grep -o '"service_account_name":"[^"]*"' | cut -d'"' -f4)"
rm -f /tmp/login.json /tmp/login.err
for p in pki_int/issue/vault-server pki_int/roles/evil sys/policies/acl/evil auth/kubernetes/role/evil transit/encrypt/payments-kek; do
  printf '  %-34s → %s\n' "write $p" "$(vault write "$p" common_name=x ttl=1m plaintext=eA== 2>&1 | grep -oE 'Code: [0-9]+' | head -1)"
done
printf '  %-34s → %s\n' "read pki_int/cert/ca (công khai)" "$(vault read -field=certificate pki_int/cert/ca >/dev/null 2>&1 && echo đọc được || echo lỗi)"
printf '  %-34s → %s\n' "token lookup-self" "$(vault token lookup >/dev/null 2>&1 && echo OK || echo 'Code: 403 (không có policy default)')"
