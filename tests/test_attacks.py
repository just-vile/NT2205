"""GĐ6 (Pha 9) — bộ tấn công AT-01 … AT-15 chạy trên cụm thật, cùng tấn công trên baseline P0 và kiến trúc mới.

Mỗi test lấy các ca của một AT từ các suite (tests/conftest.py → Suites), ghi vào D7 rồi khẳng định MỌI ca có kết quả
thực tế khớp mong đợi:
  * kiến trúc mới: ca tấn công bị chặn với đúng mã lý do; ca đối chứng (cùng đường đi, credential hợp lệ) được phép;
  * P0: tấn công THÀNH CÔNG như dự đoán (kế hoạch: "P0: thành công. Mới: …").

Chạy:  make gd6-attacks            (≈ 40 phút, cụm phải đang chạy: make lab-up && make unseal)
       python -m pytest tests -k "at08 or at12" -v       (một phần; D7 chỉ thay các suite đã chạy lại)
"""
from __future__ import annotations

import pytest


def check(d7, rows: list[dict], at: str, *, need_p0: bool = False) -> None:
    d7.add(rows)
    assert rows, f"{at}: không có ca nào"
    att = [r for r in rows if r["kind"] == "attack" and r["system"] == "new"]
    assert att, f"{at}: không có ca tấn công trên kiến trúc mới"
    if need_p0:
        assert any(r["system"] == "P0" for r in rows), f"{at}: thiếu ca đối chiếu P0"
    bad = [f"{r['case_id']}[{r['system']}]: mong đợi {r['expected_decision']} {r['expected_reason']!r}, "
           f"thực tế {r['actual_decision']} {r['actual_reason']!r}" for r in rows if r["result"] != "PASS"]
    assert not bad, f"{at}: {len(bad)}/{len(rows)} ca trượt:\n  " + "\n  ".join(bad)


def test_at01_rogue_pod_direct_call(lab_suites, d7):
    """I1 — pod lạ cùng subnet: P0 tin IP + key dùng chung (thành công); mới: không SVID → không qua handshake."""
    rows = lab_suites.rows("gd6-p0", "AT-01") + lab_suites.rows("gd3", "AT-01")
    check(d7, rows, "AT-01", need_p0=True)


def test_at02_wrong_sa_or_image(lab_suites, d7):
    """I2 — đúng nhãn nhưng sai image digest / sai service account / namespace lạ → SPIRE không cấp SVID."""
    rows = lab_suites.rows("gd3", "AT-02") + lab_suites.rows("gd6-at02", "AT-02")
    check(d7, rows, "AT-02")


def test_at03_foreign_ca(lab_suites, d7):
    """I9 — chứng chỉ do CA tự dựng ký (đúng định dạng SPIFFE ID, hoặc trust domain khác) → chain không về bundle."""
    check(d7, lab_suites.rows("gd3", "AT-03"), "AT-03")


def test_at04_impersonation_with_valid_svid(lab_suites, d7):
    """I2, I6 — report-svc dùng SVID hợp lệ của mình giả làm order-svc; server giả danh tính (client đòi exact ID)."""
    rows = lab_suites.rows("gd6-p0", "AT-04") + lab_suites.rows("gd3", "AT-04")
    check(d7, rows, "AT-04", need_p0=True)


def test_at05_expired_svid_and_agent_down(lab_suites, d7):
    """I3 — SVID hết hạn bị từ chối (mTLS + RFC 9421); Agent ngừng: pod mới không mở cổng; P0: key không hết hạn."""
    rows = lab_suites.rows("gd6-p0", "AT-05") + lab_suites.rows("gd3", "AT-05") + lab_suites.rows("gd6-at05", "AT-05")
    check(d7, rows, "AT-05", need_p0=True)


def test_at06_replay_stolen_jwt_svid(lab_suites, d7):
    """I4 — phát lại request đã ký / JWT-SVID đánh cắp từ pod khác; P0: phát lại được."""
    rows = lab_suites.rows("gd6-p0", "AT-06") + lab_suites.rows("gd3", "AT-06")
    check(d7, rows, "AT-06", need_p0=True)


def test_at07_compromised_gateway_tamper(lab_suites, d7):
    """I4, I10 — gateway bị chiếm sửa body / X-User; P0: sửa được trên HTTP thuần."""
    rows = lab_suites.rows("gd6-p0", "AT-07") + lab_suites.rows("gd3", "AT-07")
    check(d7, rows, "AT-07", need_p0=True)


def test_at08_authenticated_but_unauthorized(lab_suites, d7):
    """I5 — SVID hợp lệ nhưng OPA Deny (có reason + policy_version); P0: report-svc tạo được thanh toán."""
    rows = lab_suites.rows("gd6-p0", "AT-08") + lab_suites.rows("gd4-authz", "AT-08")
    check(d7, rows, "AT-08", need_p0=True)


def test_at09_opa_down_fail_closed(lab_suites, d7):
    """I5 — OPA 0 pod / bị chặn mạng → mọi request bị từ chối (pdp_*), rồi khôi phục."""
    check(d7, lab_suites.rows("gd4-failclosed", "AT-09"), "AT-09")


def test_at10_forward_user_token(lab_suites, d7):
    """I7 — chuyển tiếp nguyên token Keycloak tới payment-svc → sai typ/aud, thiếu act."""
    check(d7, lab_suites.rows("gd4-authz", "AT-10"), "AT-10")


def test_at11_privilege_escalation_sts(lab_suites, d7):
    """I7 — xin scope rộng hơn / aud khác / actor đánh cắp / dùng sai token ủy quyền → STS hoặc payment-svc từ chối."""
    check(d7, lab_suites.rows("gd4-authz", "AT-11"), "AT-11")


def test_at12_kek_misuse(lab_suites, d7):
    """I6 — report-svc (và mọi service khác) không dùng được payments-kek; P0: report-svc đọc số thẻ dạng rõ."""
    rows = lab_suites.rows("gd6-p0", "AT-12") + lab_suites.rows("gd5-keys", "AT-12")
    check(d7, rows, "AT-12", need_p0=True)


def test_at13_revocation_to_deny(lab_suites, d7):
    """I8 — diễn tập xoay vòng (TTL 5 phút) rồi thu hồi entry payment-svc; revocation-to-deny ≤ TTL; khôi phục."""
    rows = lab_suites.get("gd6-at13")
    check(d7, rows, "AT-13")
    deny = next(r for r in rows if r["case_id"] == "AT13-04")
    assert deny["metric"], "thiếu số đo revocation_to_deny_s"


def test_at14_static_secrets(lab_suites, d7):
    """I3 — gitleaks repo/lịch sử/image + giá trị env runtime: P0 có API key/connection string; mới: không."""
    rows = lab_suites.get("at14") + lab_suites.rows("gd6-p0", "AT-14")
    check(d7, rows, "AT-14", need_p0=True)


def test_at15_imds_from_pod(lab_suites, d7):
    """I1, I3 — pod gọi 169.254.169.254: IMDSv2 hop limit 1 chặn, v1 401; host không có IAM instance profile."""
    check(d7, lab_suites.rows("gd6-at15"), "AT-15")


def test_drill_spire_server_down(lab_suites, d7):
    """Diễn tập: SPIRE Server ngừng — SVID đã cấp vẫn dùng được; workload mới / JWT-SVID mới không có; khôi phục."""
    rows = lab_suites.get("gd6-spire-down")
    d7.add(rows)
    bad = [f"{r['case_id']}: {r['expected_decision']} vs {r['actual_decision']} {r['actual_reason']}"
           for r in rows if r["result"] != "PASS"]
    assert rows and not bad, "\n".join(bad)
