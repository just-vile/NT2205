"""Chạy TRONG pod edge/gd4-user (không SVID): export realm nt2205 qua Admin REST API rồi làm sạch.

Dòng stdin đầu: JSON {"base": URL Keycloak, "username", "password" (admin bootstrap), "root_pem"}; phần còn lại: file này.
partial-export không chứa user/credential; vẫn quét bỏ mọi trường bí mật còn sót (client secret, khóa realm,
giá trị đã che "**********"). Kết quả: JSON realm đã làm sạch trên stdout.
"""
import json
import re
import ssl

import httpx

CFG = json.loads(globals().get("CFG_LINE") or "{}")
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_verify_locations(cadata=CFG["root_pem"])
# Tên trường chứa bí mật (khớp CHÍNH XÁC, không theo chuỗi con: passwordPolicy, resetCredentialsFlow… là cấu hình).
SECRET = {"secret", "privateKey", "certificate", "credentials", "password", "ecdsaPrivateKey", "ecPrivateKey",
          "secretKey", "hmacSecret", "aesSecret", "registrationAccessToken"}
MASK = "**********"

with httpx.Client(verify=ctx, timeout=30, trust_env=False) as c:
    t = c.post(f"{CFG['base']}/realms/master/protocol/openid-connect/token",
               data={"grant_type": "password", "client_id": "admin-cli", "username": CFG["username"],
                     "password": CFG["password"]}).raise_for_status().json()["access_token"]
    r = c.post(f"{CFG['base']}/admin/realms/nt2205/partial-export",
               params={"exportClients": "true", "exportGroupsAndRoles": "true"},
               headers={"authorization": f"Bearer {t}"}).raise_for_status().json()
    c.post(f"{CFG['base']}/realms/master/protocol/openid-connect/logout",
           data={"client_id": "admin-cli"}, headers={"authorization": f"Bearer {t}"})

removed = []


def clean(x, path=""):
    if isinstance(x, dict):
        out = {}
        for k, v in x.items():
            if k in SECRET or v == MASK or v == [MASK]:
                removed.append(f"{path}/{k}")
                continue
            out[k] = clean(v, f"{path}/{k}")
        return out
    if isinstance(x, list):
        return [clean(v, f"{path}[]") for v in x if v != MASK]
    return x


r = clean(r)
r.pop("users", None)
r["_sanitized"] = {"tool": "keycloak/export.py", "removed_fields": sorted(set(re.sub(r"\[\]", "", p) for p in removed))}
print(json.dumps(r, ensure_ascii=False, indent=2, sort_keys=True))
