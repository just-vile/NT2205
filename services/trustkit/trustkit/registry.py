"""Đọc platform/identities/registry.yaml (mount vào pod làm ConfigMap `nt2205-registry`).

Danh tính mong đợi lấy từ đây, không viết cứng trong code service.

Xác thực ≠ phân quyền (GĐ4, I5):
  * `allowed_callers` (GĐ3) — nếu một service CÓ khai báo, listener mTLS/chữ ký chỉ nhận đúng các ID đó.
  * registry v3 không khai báo `allowed_callers`: listener nhận mọi workload ĐÃ ĐĂNG KÝ trong registry
    (so khớp chính xác từng ID — không phải "bất kỳ SVID nào của nt2205.lab"); ai được làm gì do PEP hỏi
    OPA quyết định (policies/nt2205/authz.rego). Nhờ đó report-svc được xác thực là report-svc rồi bị OPA
    từ chối có lý do + policy_version (AT-08), thay vì bị cắt ở handshake.
  * Client luôn đòi đúng MỘT ID của bên bị gọi (không đổi so với GĐ3).

Mục ngoài `services` (GĐ4): `pdp` (OPA), `keycloak` (issuer/JWKS người dùng), `vault`, `sts`.
GĐ5: `database` (PostgreSQL, role Vault DB theo service), `keys` (khóa Transit), `audit` (chuỗi băm, điểm neo).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

import yaml

from .spiffeid import PeerPolicy, parse

DEFAULT_PATH = os.environ.get("NT2205_REGISTRY", "/etc/nt2205/registry.yaml")


@dataclass(frozen=True)
class Service:
    name: str
    spiffe_id: str
    endpoint: str | None = None
    proxy_endpoint: str | None = None
    logical_uri: str | None = None
    wake_url: str | None = None
    allowed_callers: tuple | None = None
    routes: tuple = field(default=())


class Registry:
    def __init__(self, data: dict):
        self.data = data
        self.version = data.get("version")
        self.trust_domain = data["trust_domain"]
        self.jwt_issuer = data.get("jwt_issuer")
        self.services: dict[str, Service] = {}
        for name, s in (data.get("services") or {}).items():
            sid = str(parse(s["spiffe_id"]))
            ac = s.get("allowed_callers")
            self.services[name] = Service(
                name=name, spiffe_id=sid, endpoint=s.get("endpoint"), proxy_endpoint=s.get("proxy_endpoint"),
                logical_uri=s.get("logical_uri") or f"https://{name}.{s.get('namespace', '')}.svc".replace("..", "."),
                wake_url=s.get("wake_url"), allowed_callers=tuple(ac) if ac is not None else None,
                routes=tuple(s.get("routes") or ()))
        for s in self.services.values():
            for c in s.allowed_callers or ():
                if c not in self.services:
                    raise ValueError(f"{s.name}: unknown caller {c}")
        self.pdp = data.get("pdp") or {}
        self.keycloak = data.get("keycloak") or {}
        self.vault = data.get("vault") or {}
        self.sts = data.get("sts") or {}
        self.database = data.get("database") or {}   # GĐ5: PostgreSQL + role Vault DB theo service
        self.keys = data.get("keys") or {}           # GĐ5: tên khóa Transit theo mục đích
        self.audit = data.get("audit") or {}         # GĐ5: chuỗi băm + điểm neo

    def vault_role(self, name: str) -> str:
        """Role JWT của Vault cho service `name` (mặc định = tên service; bound_subject = SPIFFE ID của nó)."""
        return (self.vault.get("roles") or {}).get(name, name)

    @classmethod
    def load(cls, path: str = DEFAULT_PATH) -> "Registry":
        with open(path, encoding="utf-8") as f:
            return cls(yaml.safe_load(f))

    def id(self, name: str) -> str:
        return self.services[name].spiffe_id

    def name_of(self, spiffe_id: str) -> str | None:
        return next((n for n, s in self.services.items() if s.spiffe_id == spiffe_id), None)

    def callers_policy(self, name: str, callers: list[str] | tuple | None = None) -> PeerPolicy:
        """Tập ID được XÁC THỰC ở listener của `name`: allowed_callers nếu khai báo, nếu không mọi workload
        đã đăng ký (exact match). Đây không phải quyết định phân quyền."""
        if callers is None:
            callers = self.services[name].allowed_callers
        if callers is None:
            ids, label = [s.spiffe_id for s in self.services.values()], f"{name}.registered_workloads"
        else:
            ids, label = [self.id(c) for c in callers], f"{name}.allowed_callers"
        return PeerPolicy(self.trust_domain, ids, name=label)

    def server_policy(self, name: str) -> PeerPolicy:
        return PeerPolicy(self.trust_domain, [self.id(name)], name=f"expect {name}")
