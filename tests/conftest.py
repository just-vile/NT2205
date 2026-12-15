"""GĐ6 — fixture chung cho pytest AT-01 … AT-15 (chạy trên laptop, điều khiển cụm qua SSH tới cp-01).

  lab   : các "suite" chạy trên cụm (mỗi suite một lần/phiên, cache) → dòng D7 đã chuẩn hóa
  d7    : ghi nhận dòng D7 của từng test; cuối phiên ghi evidence/D7_attacks.csv (gộp với lần chạy trước theo suite)
          + docs/GD6/evidence/summary-attacks-<TS>.txt

Biến môi trường: GD6_TS (nhãn lần chạy). Không token/secret nào được ghi (lab.guard chặn JWT, token Vault).
"""
from __future__ import annotations

import csv
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections import OrderedDict
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import lab  # noqa: E402

D7_CSV = lab.ROOT / "evidence" / "D7_attacks.csv"
RECORDED: "OrderedDict[str, dict]" = OrderedDict()

# ca GĐ3 không gắn AT trong GĐ3 → AT gần nhất trong bộ 15 kịch bản
GD3_AT = {"C-03": "AT-04", "C-09": "AT-01", "C-10": "AT-01", "D-12": "AT-06", "C-06": "AT-03", "D-15": "AT-03",
          "D-02": "đối chứng AT-06"}


# GĐ4 đổi chỗ ra quyết định (docs/GD4/README.md §8.1): quyền gọi chuyển từ listener sang OPA, payment-svc đòi token ủy
# quyền. Bộ test GĐ3 giữ nguyên request; GĐ6 chấm theo mong đợi SAU GĐ4 (quyết định + lý do), ghi rõ trong scenario.
GD4_CHANGED = {
    "C-02": ("deny", "caller_not_permitted"), "C-11": ("deny", "caller_not_permitted"),
    "D-11": ("deny", "jwt_sub_mismatch"),
    "C-07": ("allow", "authn_ok"), "D-02": ("allow", "authn_ok"),   # đối chứng lớp xác thực; PEP trả 403 token_required
}


# ca TLS-mode (không trace_id): report.py GĐ3 chỉ ghép log TLS/authn → lấy quyết định PEP (authz) theo bên gọi + service
# đích + cửa sổ thời gian của ca (raw gd3-negative + gd3-logs của chính lần chạy)
GD4_PEP_CALLER = {"C-02": ("payment-svc", "report-svc"), "C-11": ("order-svc", "report-svc"),
                  "C-07": ("payment-svc", "order-svc")}


def _pep_events(neg: Path, logs: Path) -> dict:
    from datetime import datetime
    win = {}
    for l in open(neg, encoding="utf-8"):
        if l.startswith("{"):
            d = json.loads(l)
            if d.get("id") in GD4_PEP_CALLER:
                win[d["id"]] = (float(d["t_start"]) - 0.5, float(d["t_end"]) + 0.5)
    out = {}
    for l in open(logs, encoding="utf-8"):
        if not l.startswith("{"):
            continue
        e = json.loads(l)
        try:
            t = datetime.fromisoformat(e["ts"].replace("Z", "+00:00")).timestamp()
        except (KeyError, ValueError):
            continue
        for cid, (a, b) in win.items():
            svc, caller = GD4_PEP_CALLER[cid]
            if a <= t <= b and e.get("service") == svc and (e.get("caller") or "").endswith("/sa/" + caller):
                out.setdefault(cid, {})[e.get("event")] = e
    return out


def _gd4_expect(r: dict, pep: dict | None = None) -> dict:
    exp = GD4_CHANGED.get(r.get("id"))
    if not exp:
        return r
    r = dict(r)
    ev = (pep or {}).get(r.get("id")) or {}
    if ev:
        an, az = ev.get("authn") or {}, ev.get("authz") or {}
        r["server_log_reason"] = an.get("reason") or r.get("server_log_reason")
        if az:
            r["actual_decision"] = "allow" if az.get("decision") == "allow" else "deny"
            r["actual_reason"] = f"{az.get('reason')} (PEP, policy {az.get('policy_version')})"
            r["server_log_detail"] = f"authn {an.get('decision')}/{an.get('reason')}; authz {az.get('decision')}/{az.get('reason')}"
    r["scenario"] = (r.get("scenario") or "") + f" [mong đợi sau GĐ4: {exp[0]} {exp[1]} — docs/GD4 §8.1; GĐ3 gốc: " \
                    f"{r.get('expected_decision')} {r.get('expected_reason')}]"
    r["expected_decision"], r["expected_reason"] = exp
    srv, st = r.get("server_log_reason") or "", str(r.get("http_status") or "")
    if exp[1] == "authn_ok":
        ok = srv == "ok"
        r["actual_decision"] = "allow" if ok else "deny"
        pz = (ev.get("authz") or {}).get("reason")
        r["actual_reason"] = f"authn_ok (PEP: HTTP {st or '?'} {pz or ''})".replace(" )", ")") if ok else (r.get("actual_reason") or srv)
    r["pass"] = "PASS" if r["actual_decision"] == exp[0] and str(r.get("actual_reason") or "").startswith(exp[1]) else "FAIL"
    return r


def _fix_at(r: dict) -> dict:
    """Ca GĐ4/GĐ5 không gắn AT (setup, đối chứng) → suy từ mã ca ATnn-xx."""
    if not (r.get("at") or "").strip():
        m = re.match(r"^AT(\d\d)-", r.get("id") or "")
        if m:
            exp = str(r.get("expected_status") or r.get("expected_decision") or "")
            r["at"] = f"đối chứng AT-{m.group(1)}" if exp.startswith("2") or exp == "allow" else f"AT-{m.group(1)}"
    return r


class Suites:
    def __init__(self) -> None:
        self._cache: dict[str, list[dict]] = {}

    def get(self, key: str) -> list[dict]:
        if key not in self._cache:
            self._cache[key] = getattr(self, "_" + key.replace("-", "_"))()
        return self._cache[key]

    def rows(self, key: str, *ats: str) -> list[dict]:
        out = []
        for r in self.get(key):
            a = r["at"]
            if not ats or a in ats or any(a.endswith(x) for x in ats):
                out.append(r)
        return out

    # ---- GĐ3: test âm Track C (mTLS) + D (RFC 9421), AT-02 theo digest
    def _gd3(self) -> list[dict]:
        since = lab.since_now()
        lab.remote("gd6", "warm", "start", tag="gd6-warm", timeout=300)   # payment-svc scale-to-zero → ca TLS cần ≥ 1 pod
        try:
            lab.remote("gd3", "negative", tag="gd3-negative", timeout=1500)
            lab.remote("gd3", "at02", tag="gd3-at02", timeout=600)
        finally:
            lab.remote("gd6", "warm", "stop", tag="gd6-warm-stop", timeout=120)
        time.sleep(3)
        lab.remote("gd3", "logs", since, tag="gd3-logs", timeout=300)
        rows = lab.gd3_rows(lab.raw_path("gd3-negative"), lab.raw_path("gd3-logs"), lab.raw_path("gd3-at02"))
        pep = _pep_events(lab.raw_path("gd3-negative"), lab.raw_path("gd3-logs"))
        out = []
        for r in rows:
            r = dict(r)
            if r["id"] in GD3_AT and not (r.get("attack") or "").startswith("AT-"):
                r["attack"] = GD3_AT[r["id"]]
            if r.get("attack") == "sai trust domain":
                r["attack"] = "AT-03"
            r = _gd4_expect(r, pep)
            out.append(lab.normalize(r, "gd3 negative+at02 (scripts/gd3/remote.sh)"))
        return out

    # ---- GĐ4: AT-08/10/11 và AT-09
    def _gd4_authz(self) -> list[dict]:
        rows = lab.remote("gd4", "authz", timeout=1800)
        out = []
        for r in rows:
            if (r.get("id") or "").startswith("G4-"):
                continue  # lấy token Keycloak (setup), không phải ca kiểm thử
            out.append(lab.normalize(_fix_at(r), "gd4 authz (scripts/gd4/remote.sh)"))
            for i, rep in enumerate(r.get("repeats") or []):
                b = rep.get("body") if isinstance(rep.get("body"), dict) else {}
                reason = b.get("reason") or ""
                out.append(lab.normalize({
                    "id": f"{r['id']}r{i + 1}", "at": r.get("at"), "track": r.get("track"), "actor": r.get("actor"),
                    "target": r.get("target"), "desc": f"Lần {i + 2} cùng token ủy quyền (phát lại jti)",
                    "expected_status": "401", "expected_reason": "delegation_jti_replay",
                    "actual_status": rep.get("status"), "actual_reason": reason,
                    "pass": rep.get("status") == 401 and reason.startswith("delegation_jti_replay")},
                    "gd4 authz (scripts/gd4/remote.sh)"))
        return out

    def _gd4_failclosed(self) -> list[dict]:
        rows = lab.remote("gd4", "failclosed", timeout=1200)
        return [lab.normalize(_fix_at(r), "gd4 failclosed (scripts/gd4/remote.sh)")
                for r in rows if not (r.get("id") or "").startswith("G4-")]

    # ---- GĐ5: AT-12
    def _gd5_keys(self) -> list[dict]:
        rows = lab.remote("gd5", "keys", timeout=1200)
        return [lab.normalize(_fix_at(r), "gd5 keys (scripts/gd5/remote.sh)") for r in rows]

    # ---- GĐ6
    def _gd6(self, *args: str, timeout: float = 1800) -> list[dict]:
        rows = lab.remote("gd6", *args, timeout=timeout)
        return [lab.normalize(r, f"gd6 {args[0]} (scripts/gd6/remote.sh)") for r in rows]

    def _gd6_p0(self):
        return self._gd6("p0", timeout=600)

    def _gd6_at02(self):
        return self._gd6("at02", timeout=600)

    def _gd6_at05(self):
        return self._gd6("at05", timeout=1500)

    def _gd6_at13(self):
        rows = self._gd6("at13", os.environ.get("GD6_REVOKE_TTL", "5m"), timeout=2700)
        for m in ("mtls", "wlapi"):   # dữ liệu theo dõi mỗi giây (serial, notAfter, lý do) → dòng thời gian AT-13
            p = lab.ssh("cp-01", f"cat ~/gd6-state/at13-{m}.jsonl", timeout=60)
            txt = p.stdout.decode("utf-8", "replace")
            lab.guard(txt, f"at13-{m}")
            lab.save(f"at13-{m}", txt)
        return rows

    def _gd6_spire_down(self):
        return self._gd6("spire-down", timeout=1200)

    def _gd6_at15(self):
        return self._gd6("at15", timeout=600)

    # ---- AT-14: gitleaks (repo, lịch sử, image — scripts/gd5.sh secrets) + quét giá trị env runtime của pod
    def _at14(self) -> list[dict]:
        env = dict(os.environ, GD5_EVID=str(lab.EVID))
        lab.log("AT-14: gitleaks repo/lịch sử/image (scripts/gd5.sh secrets) …")
        p = subprocess.run([lab.BASH, lab.posix(lab.ROOT / "scripts/gd5.sh"), "secrets"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", env=env, timeout=1800)
        txt = p.stdout
        lab.save("at14-gitleaks", txt + "\n--- stderr ---\n" + p.stderr, "txt")
        def num(pat):
            m = re.search(pat, txt)
            return int(m.group(1)) if m else -1
        n_repo = num(r"repo \(cây làm việc\): (-?\d+)")
        n_hist = num(r"lịch sử git: (-?\d+)")
        n_img = num(r"/app trong image: (-?\d+)")
        n_can = num(r"đối chứng dương: (-?\d+)")
        ok5 = "KẾT QUẢ AT-14: ĐẠT" in txt
        out = []
        def add(cid, kind, target, n, desc, system="new", exp="deny", ok=None):
            act = "allow" if n > 0 else "deny"
            out.append(lab.normalize({
                "id": cid, "at": "AT-14" if kind == "attack" else "đối chứng AT-14", "system": system, "track": "G/H",
                "attacker": "gitleaks v8.28.0 (--redact)", "target": target, "desc": desc,
                "expected_decision": exp, "expected_reason": "no_findings" if exp == "deny" else "findings",
                "actual_decision": act, "actual_reason": f"findings={n}", "findings": n,
                "pass": (act == exp) if ok is None else ok}, "at14 (scripts/gd5.sh secrets + env pod)", system))
        add("AT14-01", "attack", "repo: file theo dõi + chưa ignore", n_repo, "Secret tĩnh trong cây làm việc")
        add("AT14-02", "attack", "lịch sử git (mọi commit)", n_hist, "Secret từng bị commit")
        add("AT14-03", "attack", "/app của 5 image service + P0", n_img, "Secret đóng gói trong image")
        add("AT14-04", "control", "file kiểu P0 (API_KEY + DATABASE_URL ngẫu nhiên)", n_can,
            "Đối chứng dương: cùng cấu hình/allowlist vẫn bắt được secret thật", exp="allow")
        out.append(lab.normalize({
            "id": "AT14-05", "at": "AT-14", "track": "G/H", "attacker": "kubectl (đọc spec pod)",
            "target": "env/envFrom/volume Secret của 5 service", "expected_decision": "deny",
            "expected_reason": "no_static_secret", "actual_decision": "deny" if ok5 else "allow",
            "actual_reason": "no_static_secret" if ok5 else "xem at14-gitleaks", "pass": ok5,
            "desc": "Kiểm kê cụm: 5 service không dùng Secret K8s nào cho credential (ngoại lệ: chứng chỉ TLS biên gateway)"},
            "at14 (scripts/gd5.sh secrets + env pod)"))
        out += self._env_scan()
        return out

    def _env_scan(self) -> list[dict]:
        """Giá trị biến môi trường THẬT của từng pod (kubectl exec env) → gitleaks --redact. File env chỉ nằm trong
        thư mục tạm trên laptop trong lúc quét rồi bị xóa; báo cáo chỉ có RuleID/tên file."""
        # chỉ pod service thật: bỏ pod thử/đo của GĐ6 (nhãn nt2205.lab/test) dù mang cùng nhãn service
        pods = [("shop", "app.kubernetes.io/name=order-svc,!nt2205.lab/test", "order-svc", "new"),
                ("shop", "serving.knative.dev/service=payment-svc,!nt2205.lab/test", "payment-svc", "new"),
                ("shop", "app.kubernetes.io/name=report-svc,!nt2205.lab/test", "report-svc", "new"),
                ("edge", "app.kubernetes.io/name=gateway,!nt2205.lab/test", "gateway", "new"),
                ("security", "app.kubernetes.io/name=sts,!nt2205.lab/test", "sts", "new"),
                ("p0", "app=order-svc", "p0-order-svc", "P0"), ("p0", "app=payment-svc", "p0-payment-svc", "P0"),
                ("p0", "app=report-svc", "p0-report-svc", "P0")]
        out = []
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "env"; src.mkdir()
            got = {}
            # payment-svc scale-to-zero: đánh thức qua kourier-internal rồi chờ pod Running
            lab.ssh("cp-01", "IP=$(kubectl -n knative-serving get svc kourier-internal -o jsonpath='{.spec.clusterIP}'); "
                             "for i in 1 2 3; do curl -s -o /dev/null -m 20 -H 'Host: payment-svc.shop.svc.cluster.local' "
                             "http://$IP/healthz && break; sleep 2; done; "
                             "kubectl -n shop wait --for=condition=Ready pod -l serving.knative.dev/service=payment-svc "
                             "--timeout=90s >/dev/null 2>&1", timeout=180)
            for ns, sel, name, system in pods:
                p = lab.ssh("cp-01", f"P=$(kubectl -n {ns} get pod -l {sel} --field-selector=status.phase=Running "
                                      f"-o jsonpath='{{.items[0].metadata.name}}'); [ -n \"$P\" ] && "
                                      f"kubectl -n {ns} exec $P -c app -- env", timeout=120)
                if p.returncode == 0 and p.stdout:
                    (src / f"{name}.env").write_bytes(p.stdout)
                    got[name] = len(p.stdout.splitlines())
            rep = Path(tmp) / "rep"; rep.mkdir()
            def win(x: Path) -> str:
                return str(x).replace("\\", "/")
            cmd = ["docker", "run", "--rm", "-v", f"{win(lab.ROOT / '.gitleaks.toml')}:/cfg/gitleaks.toml:ro",
                   "-v", f"{win(src)}:/src:ro", "-v", f"{win(rep)}:/out", "zricethezav/gitleaks:v8.28.0", "dir", "/src",
                   "--redact", "--no-banner", "--exit-code", "0", "--config", "/cfg/gitleaks.toml",
                   "--report-format", "json", "--report-path", "/out/env.json"]
            p = subprocess.run(cmd, capture_output=True, env=dict(os.environ, MSYS_NO_PATHCONV="1"), timeout=600)
            try:
                findings = json.loads((rep / "env.json").read_text(encoding="utf-8") or "[]")
            except (OSError, ValueError):
                findings = None
        lab.save("at14-env-scan", json.dumps({"pods_env_lines": got, "gitleaks_rc": p.returncode,
                                              "findings": [{k: f.get(k) for k in ("RuleID", "File", "StartLine")}
                                                           for f in (findings or [])]}, ensure_ascii=False, indent=1), "json")
        for ns, sel, name, system in pods:
            n = -1 if findings is None or name not in got else sum(1 for f in findings if Path(f.get("File", "")).stem == name)
            rules = sorted({f.get("RuleID") for f in findings or [] if Path(f.get("File", "")).stem == name})
            exp = "allow" if system == "P0" else "deny"
            act = "allow" if n > 0 else "deny"
            out.append(lab.normalize({
                "id": f"AT14-ENV-{name}", "at": "AT-14", "system": system, "track": "G/H",
                "attacker": "ai exec/đọc được env của pod (gitleaks --redact)", "target": f"env runtime {ns}/{name}",
                "expected_decision": exp, "expected_reason": "findings" if exp == "allow" else "no_findings",
                "actual_decision": act, "actual_reason": f"findings={n} {','.join(rules)}".strip(), "findings": n,
                "pass": n >= 0 and act == exp,
                "desc": "P0: API_KEY + DATABASE_URL tĩnh trong env (tấn công thành công)" if system == "P0"
                        else "Kiến trúc mới: env không chứa secret (SVID/JWT-SVID/credential DB chỉ trong RAM)"},
                "at14 (env pod)", system))
        return out


@pytest.fixture(scope="session")
def lab_suites() -> Suites:
    if not lab.SSH_CFG.exists():
        pytest.skip("thiếu infra/ssh_config — chạy make lab-up")
    p = lab.ssh("cp-01", "kubectl get nodes --no-headers | grep -c ' Ready'", timeout=60)
    if p.returncode != 0:
        pytest.skip(f"không SSH được cp-01: {p.stderr.decode(errors='replace')[:200]}")
    return Suites()


class D7:
    def add(self, rows: list[dict]) -> None:
        for r in rows:
            RECORDED[f"{r['suite']}|{r['case_id']}|{r['system']}"] = r


@pytest.fixture(scope="session")
def d7() -> D7:
    return D7()


def pytest_sessionfinish(session, exitstatus):
    if not RECORDED:
        return
    rows = list(RECORDED.values())
    keys = {(r["case_id"], r["system"]) for r in rows}
    old = []
    if D7_CSV.exists():
        with open(D7_CSV, encoding="utf-8-sig") as f:
            old = [r for r in csv.DictReader(f) if (r.get("case_id"), r.get("system")) not in keys]
    allrows = old + rows
    order = {f"AT-{i:02d}": i for i in range(1, 16)}

    def key(r):
        a = r["at"]
        m = re.search(r"AT-\d\d", a)
        return (order.get(m.group(0), 99) if m else 98, 0 if r["system"] == "P0" else 1,
                {"attack": 0, "control": 1, "drill": 2}.get(r["kind"], 3), r["case_id"])
    allrows.sort(key=key)
    D7_CSV.parent.mkdir(parents=True, exist_ok=True)
    with open(D7_CSV, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=lab.D7_FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(allrows)
    lab.EVID.mkdir(parents=True, exist_ok=True)
    L = [f"# GĐ6 — tổng hợp D7 (evidence/D7_attacks.csv) — lần chạy {lab.TS}", ""]
    L.append(f"{'AT':18} {'hệ':4} {'ca tấn công':>11} {'bị chặn':>8} {'đối chứng':>10} {'diễn tập':>9} {'ĐẠT':>5} {'TRƯỢT':>6}")
    groups: dict = OrderedDict()
    for r in allrows:
        m = re.search(r"AT-\d\d", r["at"])
        g = (m.group(0) if m else r["at"] or "khác", r["system"])
        groups.setdefault(g, []).append(r)
    tot = {"att": 0, "blk": 0, "ok": 0, "n": 0}
    for (a, sysn), rs in groups.items():
        att = [r for r in rs if r["kind"] == "attack"]
        blk = sum(r["attack_blocked"] == "yes" for r in att)
        ok = sum(r["result"] == "PASS" for r in rs)
        L.append(f"{a[:18]:18} {sysn:4} {len(att):11} {blk:8} {sum(r['kind'] == 'control' for r in rs):10} "
                 f"{sum(r['kind'] == 'drill' for r in rs):9} {ok:5} {len(rs) - ok:6}")
        if sysn == "new":
            tot["att"] += len(att); tot["blk"] += blk
        tot["ok"] += ok; tot["n"] += len(rs)
    p0 = [r for r in allrows if r["system"] == "P0" and r["kind"] == "attack"]
    L += ["", f"Kiến trúc mới: {tot['blk']}/{tot['att']} ca tấn công bị chặn.",
          f"Baseline P0: {sum(r['attack_blocked'] == 'no' for r in p0)}/{len(p0)} ca tấn công thành công (đúng dự đoán).",
          f"Tổng: {tot['ok']}/{tot['n']} dòng D7 có kết quả khớp mong đợi (result=PASS)."]
    fails = [r for r in allrows if r["result"] != "PASS"]
    if fails:
        L += ["", "TRƯỢT:"] + [f"  {r['case_id']} ({r['at']}, {r['system']}): mong đợi {r['expected_decision']} "
                               f"{r['expected_reason']} — thực tế {r['actual_decision']} {r['actual_reason']}" for r in fails]
    txt = "\n".join(L) + "\n"
    (lab.EVID / f"summary-attacks-{lab.TS}.txt").write_text(txt, encoding="utf-8")
    print("\n" + txt, file=sys.stderr)
    _update_d2(allrows)


D2_CSV = lab.ROOT / "evidence" / "D2_credential_lifecycle.csv"
LIFECYCLE = re.compile(r"^(AT13-0\d|AT05-1\d|SD-0\d)$")


def _update_d2(allrows: list[dict]) -> None:
    """Kế hoạch (chỉ số "Vòng đời credential"): revocation-to-deny, xoay vòng, Agent/Server ngừng cũng vào D2.
    Thêm/thay các hàng scenario gd6_* (giữ nguyên hàng GĐ2); số đo nằm ở cột gd6_metric (JSON, như D7)."""
    life = [r for r in allrows if LIFECYCLE.match(r["case_id"])]
    if not life or not D2_CSV.exists():
        return
    with open(D2_CSV, encoding="utf-8-sig", newline="") as f:
        rd = csv.DictReader(f)
        fields = list(rd.fieldnames or [])
        old = [r for r in rd if not (r.get("scenario") or "").startswith("gd6_")]
    for extra in ("gd6_metric",):
        if extra not in fields:
            fields.append(extra)
    scen = {"AT13": "gd6_revocation_rotation", "AT05": "gd6_agent_down", "SD-0": "gd6_spire_server_down"}
    new = []
    for i, r in enumerate(life, 1):
        m = json.loads(r["metric"]) if r.get("metric") else {}
        new.append({"record_id": f"D2-G6-{i:02d}", "scenario": scen[r["case_id"][:4]], "run": r["run_ts"],
                    "event": f"{r['case_id']}: {r['scenario'][:120]}",
                    "service": "payment-svc" if r["case_id"].startswith("AT13") else "order-svc",
                    "rotation_frac_ttl": m.get("rotation_frac_ttl", ""), "result": r["result"].lower(),
                    "error": "" if r["result"] == "PASS" else r["actual_reason"],
                    "source": f"evidence/D7_attacks.csv#{r['case_id']}", "gd6_metric": r.get("metric", "")})
    with open(D2_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(old + new)
