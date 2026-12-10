"""Đọc platform/identities/registry.yaml (mount vào pod làm ConfigMap `nt2205-registry`).

Danh tính mong đợi và allowed_callers lấy từ đây, không viết cứng trong code service.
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
    allowed_callers: tuple = ()
    routes: tuple = field(default=())


class Registry:
    def __init__(self, data: dict):
        self.version = data.get("version")
        self.trust_domain = data["trust_domain"]
        self.jwt_issuer = data.get("jwt_issuer")
        self.services: dict[str, Service] = {}
        for name, s in (data.get("services") or {}).items():
            sid = str(parse(s["spiffe_id"]))
            self.services[name] = Service(
                name=name, spiffe_id=sid, endpoint=s.get("endpoint"), proxy_endpoint=s.get("proxy_endpoint"),
                logical_uri=s.get("logical_uri") or f"https://{name}.{s.get('namespace', '')}.svc".replace("..", "."),
                wake_url=s.get("wake_url"), allowed_callers=tuple(s.get("allowed_callers") or ()),
                routes=tuple(s.get("routes") or ()))
        for s in self.services.values():
            for c in s.allowed_callers:
                if c not in self.services:
                    raise ValueError(f"{s.name}: unknown caller {c}")

    @classmethod
    def load(cls, path: str = DEFAULT_PATH) -> "Registry":
        with open(path, encoding="utf-8") as f:
            return cls(yaml.safe_load(f))

    def id(self, name: str) -> str:
        return self.services[name].spiffe_id

    def callers_policy(self, name: str, callers: list[str] | tuple | None = None) -> PeerPolicy:
        names = self.services[name].allowed_callers if callers is None else callers
        return PeerPolicy(self.trust_domain, [self.id(c) for c in names], name=f"{name}.allowed_callers")

    def server_policy(self, name: str) -> PeerPolicy:
        return PeerPolicy(self.trust_domain, [self.id(name)], name=f"expect {name}")
