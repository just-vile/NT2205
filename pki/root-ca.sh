#!/usr/bin/env bash
# Root CA offline của nt2205.lab — chạy trên LAPTOP (Linux/WSL), không bao giờ trên AWS.
# Khóa bí mật Root (ECDSA P-384) được sinh BÊN TRONG token SoftHSM2 với CKA_SENSITIVE=true,
# CKA_EXTRACTABLE=false; OpenSSL chỉ dùng nó qua PKCS#11 (engine libp11), không bao giờ thấy byte khóa.
#
#   bash pki/root-ca.sh init                       # token + khóa + chứng chỉ Root (bỏ qua bước đã có)
#   bash pki/root-ca.sh sign <in.csr> <out.crt>    # ký CSR Intermediate của Vault (pathlen:1, nameConstraints)
#   bash pki/root-ca.sh show                       # đối tượng trong token + chứng chỉ Root
#   bash pki/root-ca.sh verify <int.crt> [leaf..]  # openssl verify chain về Root
#
# Trạng thái (ngoài repo): $NT2205_HOME (mặc định ~/.nt2205): softhsm2.conf, tokens/, root-ca.pin, so.pin, issued/.
# Ở Windows: gọi qua WSL —  wsl -d Ubuntu -e bash pki/root-ca.sh init
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERTS="$HERE/certs"
NT2205_HOME="${NT2205_HOME:-$HOME/.nt2205}"
TOKEN_LABEL="nt2205-root"
KEY_LABEL="root-ca"
KEY_ID="01"
MODULE="${PKCS11_MODULE:-/usr/lib/softhsm/libsofthsm2.so}"
ROOT_CRT="$CERTS/root-ca.crt"
KEY_URI="pkcs11:token=${TOKEN_LABEL};object=${KEY_LABEL};type=private"

export SOFTHSM2_CONF="$NT2205_HOME/softhsm2.conf"
umask 077

need() { command -v "$1" >/dev/null || { echo "Thiếu $1 — sudo apt-get install softhsm2 opensc libengine-pkcs11-openssl" >&2; exit 1; }; }
pin() { cat "$NT2205_HOME/root-ca.pin"; }
p11() { pkcs11-tool --module "$MODULE" "$@"; }

# OpenSSL nạp engine pkcs11 (libp11) bằng -engine; PIN đưa vào qua -passin file:<0600> nên không
# xuất hiện trong argv. libp11 tìm module PKCS#11 qua biến PKCS11_MODULE_PATH.
export PKCS11_MODULE_PATH="$MODULE"
PASSIN="file:$NT2205_HOME/root-ca.pin"

init() {
  need softhsm2-util; need pkcs11-tool; need openssl
  mkdir -p "$NT2205_HOME/tokens" "$NT2205_HOME/issued" "$CERTS"
  chmod 700 "$NT2205_HOME"
  [[ -f "$SOFTHSM2_CONF" ]] || printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n' "$NT2205_HOME" > "$SOFTHSM2_CONF"

  # 1. Token SoftHSM2 với user PIN + SO PIN ngẫu nhiên (CSPRNG). PIN lưu 0600 ngoài repo — tiện cho lab;
  #    xóa file PIN và gõ tay khi cần mức an toàn cao hơn (xem docs/GD1/README.md).
  if ! softhsm2-util --show-slots 2>/dev/null | grep -q "Label:.*$TOKEN_LABEL"; then
    openssl rand -hex 16 > "$NT2205_HOME/root-ca.pin"
    openssl rand -hex 16 > "$NT2205_HOME/so.pin"
    softhsm2-util --init-token --free --label "$TOKEN_LABEL" --pin "$(pin)" --so-pin "$(cat "$NT2205_HOME/so.pin")"
  else
    echo "Token $TOKEN_LABEL đã có."
  fi

  # 2. Cặp khóa ECDSA P-384 sinh trong token: private key sensitive, không xuất được.
  if ! p11 --token-label "$TOKEN_LABEL" --login --pin "$(pin)" --list-objects --type privkey 2>/dev/null | grep -q "label:.*$KEY_LABEL"; then
    p11 --token-label "$TOKEN_LABEL" --login --pin "$(pin)" --keypairgen --key-type EC:secp384r1 \
        --label "$KEY_LABEL" --id "$KEY_ID" --usage-sign --sensitive
  else
    echo "Khóa $KEY_LABEL đã có trong token."
  fi

  # 3. Chứng chỉ Root tự ký qua PKCS#11 (M1): 10 năm, SHA-384, serial 128 bit ngẫu nhiên.
  if [[ ! -f "$ROOT_CRT" ]]; then
    openssl req -new -x509 -config "$HERE/openssl.cnf" -engine pkcs11 -keyform engine -key "$KEY_URI" \
        -passin "$PASSIN" -sha384 -days 3650 -set_serial "0x$(openssl rand -hex 16)" -extensions v3_root -out "$ROOT_CRT"
    chmod 644 "$ROOT_CRT"
    echo "Đã tạo $ROOT_CRT"
  else
    echo "Chứng chỉ Root đã có: $ROOT_CRT"
  fi
  # Khóa công khai trong token phải khớp chứng chỉ (chứng chỉ ký đúng bằng khóa trong token).
  p11 --token-label "$TOKEN_LABEL" --read-object --type pubkey --label "$KEY_LABEL" 2>/dev/null \
    | openssl pkey -pubin -inform DER -outform PEM > "$NT2205_HOME/root-pub.pem"
  if cmp -s <(openssl x509 -in "$ROOT_CRT" -noout -pubkey) "$NT2205_HOME/root-pub.pem"; then
    echo "OK: khóa công khai trong token khớp chứng chỉ Root"
  else
    echo "LỖI: chứng chỉ Root không khớp khóa trong token" >&2; exit 1
  fi
  openssl verify -x509_strict -CAfile "$ROOT_CRT" "$ROOT_CRT"
}

sign() {
  local csr=${1:?csr} out=${2:?out}
  [[ -f "$ROOT_CRT" ]] || { echo "Chưa có Root, chạy init"; exit 1; }
  # Kiểm tra CSR trước khi ký: chữ ký tự ký của CSR hợp lệ, khóa ECDSA P-256.
  openssl req -in "$csr" -noout -verify
  openssl req -in "$csr" -noout -text | grep -q "ASN1 OID: prime256v1" \
    || { echo "Từ chối: CSR không dùng ECDSA P-256 (M2)" >&2; exit 1; }
  echo "Subject CSR: $(openssl req -in "$csr" -noout -subject)"
  local serial; serial="0x$(openssl rand -hex 16)"
  # Không dùng -copy_extensions: mọi extension của Intermediate do Root quyết định (v3_intermediate).
  openssl x509 -req -in "$csr" -CA "$ROOT_CRT" -engine pkcs11 -CAkeyform engine -CAkey "$KEY_URI" \
      -passin "$PASSIN" -sha384 -days 365 -set_serial "$serial" \
      -extfile "$HERE/openssl.cnf" -extensions v3_intermediate -out "$out"
  chmod 644 "$out"
  cp "$out" "$NT2205_HOME/issued/${serial#0x}.crt"
  echo "Đã ký Intermediate serial $serial → $out"
  openssl verify -x509_strict -CAfile "$ROOT_CRT" "$out"
}

show() {
  echo "== Slot/token"; softhsm2-util --show-slots | grep -E "Slot [0-9]|Label|Serial number|Initialized|User PIN init" | sed 's/^ */  /'
  echo "== Đối tượng trong token (private key phải: sensitive, always sensitive, never extractable)"
  p11 --token-label "$TOKEN_LABEL" --login --pin "$(pin)" --list-objects 2>/dev/null
  echo "== Chứng chỉ Root"
  openssl x509 -in "$ROOT_CRT" -noout -subject -issuer -serial -dates -fingerprint -sha256 -ext basicConstraints,keyUsage,subjectKeyIdentifier
  openssl x509 -in "$ROOT_CRT" -noout -text | grep -E "Public Key Algorithm|Public-Key|ASN1 OID|Signature Algorithm" | sort -u
}

verify() {
  local int=${1:?intermediate}; shift
  openssl verify -x509_strict -CAfile "$ROOT_CRT" "$int"
  for leaf in "$@"; do openssl verify -x509_strict -CAfile "$ROOT_CRT" -untrusted "$int" "$leaf" || true; done
}

case "${1:-}" in
  init) init ;;
  sign) shift; sign "$@" ;;
  show) show ;;
  verify) shift; verify "$@" ;;
  *) sed -n '2,12p' "$0"; exit 2 ;;
esac
