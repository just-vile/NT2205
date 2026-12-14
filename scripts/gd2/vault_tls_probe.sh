# Chạy trên cp-01: pod openssl tạm (ns security, wk-02) kiểm listener Vault: TLS 1.3 + chain về Root; TLS 1.2 bị từ chối.
set -u
kubectl -n security get secret vault-tls -o jsonpath='{.data.ca\.crt}' | base64 -d > /tmp/root.crt
kubectl -n security create configmap gd2-tls-probe-ca --from-file=ca.crt=/tmp/root.crt --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n security run gd2-tls-probe --rm -i --restart=Never --image=alpine/openssl:3.5.4 --overrides='{"spec":{
 "nodeSelector":{"nt2205.lab/role":"security"},
 "tolerations":[{"key":"nt2205.lab/role","operator":"Equal","value":"security","effect":"NoSchedule"}],
 "securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},
 "containers":[{"name":"p","image":"alpine/openssl:3.5.4","command":["sh","-c",
  "echo | openssl s_client -connect vault.security.svc:8200 -servername vault.security.svc -verify_hostname vault.security.svc -CAfile /ca/ca.crt 2>&1 | grep -E \"^depth|^Protocol|^Cipher|Verify return code\" | sort -u; echo \"-- ép TLS 1.2:\"; echo | openssl s_client -connect vault.security.svc:8200 -tls1_2 2>&1 | grep -oE \"alert [a-z ]+|protocol version|no protocols available|handshake failure\" | head -1; echo \"-- HTTP thường:\"; wget -q -O- -T 5 http://vault.security.svc:8200/v1/sys/health 2>&1 | head -c 120; echo \" (exit $?)\""],
  "securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}},
  "volumeMounts":[{"name":"ca","mountPath":"/ca"}]}],
 "volumes":[{"name":"ca","configMap":{"name":"gd2-tls-probe-ca"}}]}}' 2>&1 | grep -vE "^pod .* deleted|If you don't see|All commands and output"
kubectl -n security delete configmap gd2-tls-probe-ca >/dev/null; rm -f /tmp/root.crt
