"""GĐ6 — ứng dụng tối thiểu cho đo cold start Knative "có / không có SVID" (cùng image payment-svc ghim digest).

  WAIT_SVID=1  lấy X.509-SVID qua Workload API (CSI socket) TRƯỚC khi mở cổng — như mọi service trustkit (AT-05)
  WAIT_SVID=0  mở cổng ngay (không CSI volume, không danh tính)

Hai biến thể giống hệt nhau ở mọi thứ khác (image, Python, uvicorn/Starlette, tài nguyên), nên chênh lệch thời gian
cold start = chi phí cấp SVID lúc pod khởi động. /healthz trả thời điểm tiến trình bắt đầu và lúc có SVID.
"""
from __future__ import annotations

import os
import time

import uvicorn
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

T0 = time.time()
INFO = {"wait_svid": os.environ.get("WAIT_SVID") == "1", "proc_start": None, "svid_ms": None, "serial": None}
try:
    from trustkit.source import T_PROC
    INFO["proc_start"] = T_PROC
except Exception:  # noqa: BLE001
    pass
if INFO["wait_svid"]:
    from trustkit import events
    events.set_sink(open(os.devnull, "w"))
    from trustkit.source import WorkloadAPISource
    src = WorkloadAPISource().start()
    s = src.wait(120)
    INFO["svid_ms"] = round((time.time() - T0) * 1000, 1)
    INFO["serial"] = s.serial
INFO["listen_at"] = time.time()


async def healthz(request):
    return JSONResponse(INFO)


app = Starlette(routes=[Route("/healthz", healthz), Route("/", healthz)])

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")), log_level="warning", access_log=False)
