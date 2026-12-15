// GĐ6 — k6: độ trễ theo cấu hình bảo mật (bench/server.py) và cold start Knative (bench/cold.py).
//
//   CFG=p0     POST http://<pod>:8080/bench/p0     x-api-key dùng chung
//   CFG=mtls   POST https://<pod>:8443/bench/mtls  client cert = SVID gateway (mint)
//   CFG=mtls_new   như mtls nhưng KHÔNG dùng lại kết nối (mỗi request một bắt tay TLS 1.3 mới)
//   CFG=authz  POST https://<pod>:8443/bench/authz + Bearer token Keycloak (alice, aud order-svc)
//   CFG=full   POST https://sts:8443/token (RFC 8693: subject = token alice, actor = JWT-SVID order-svc)
//              rồi POST https://<pod>:8443/bench/full + Bearer token ủy quyền (mỗi vòng một token, jti một lần)
//   CFG=cold   GET  <URL> một lần (gọi sau khi Knative đã scale về 0)
//
// File bí mật nằm trong /work (emptyDir của pod k6, bơm qua kubectl exec, xóa cùng pod): client.pem/key,
// user.jwt, actor.jwt, p0.key. Không in token. Kết quả: /work/summary.json (handleSummary).
import http from "k6/http";
import { check } from "k6";
import { Trend, Counter } from "k6/metrics";

const CFG = __ENV.CFG;
const TARGET = __ENV.TARGET || "";
const STS = __ENV.STS_URL || "https://sts.security.svc:8443";
const PAYMENT_ID = "spiffe://nt2205.lab/ns/shop/sa/payment-svc";
const RATE = parseInt(__ENV.RATE || "20");
const DURATION = __ENV.DURATION || "60s";
const tryOpen = (p) => { try { return open(p).trim(); } catch (e) { return ""; } };
const USER = CFG === "authz" || CFG === "full" ? tryOpen("/work/user.jwt") : "";
const ACTOR = CFG === "full" ? tryOpen("/work/actor.jwt") : "";
const P0KEY = CFG === "p0" ? tryOpen("/work/p0.key") : "";
const CERT = CFG !== "p0" && CFG !== "cold" ? tryOpen("/work/client.pem") : "";
const KEY = CFG !== "p0" && CFG !== "cold" ? tryOpen("/work/client.key") : "";
const hostOf = (u) => u.replace(/^https?:\/\//, "").split("/")[0].split(":")[0];

const e2e = new Trend("e2e_ms", true);           // toàn bộ một thao tác (full = đổi token + gọi)
const callMs = new Trend("call_ms", true);       // chỉ request tới máy chủ đo
const exchMs = new Trend("exchange_ms", true);   // chỉ đổi token ở sts (full)
const fails = new Counter("op_failed");

const scen = CFG === "cold"
  ? { executor: "shared-iterations", vus: 1, iterations: 1, maxDuration: "120s" }
  : { executor: "constant-arrival-rate", rate: RATE, timeUnit: "1s", duration: DURATION,
      preAllocatedVUs: 20, maxVUs: 60 };

export const options = {
  scenarios: { main: scen },
  insecureSkipTLSVerify: true,   // k6 không kiểm được URI SAN SPIFFE; phía server kiểm chain + exact ID của k6
  tlsVersion: { min: "tls1.3", max: "tls1.3" },
  tlsAuth: CERT ? [{ domains: [hostOf(TARGET), hostOf(STS)], cert: CERT, key: KEY }] : [],
  noConnectionReuse: CFG === "mtls_new",
  summaryTrendStats: ["avg", "min", "med", "p(90)", "p(95)", "p(99)", "max", "count"],
  discardResponseBodies: false,
  setupTimeout: "30s",
};

const BODY = JSON.stringify({ item: "book", amount: 120000, order_id: "o-bench" });
const PATH = { p0: "/bench/p0", mtls: "/bench/mtls", mtls_new: "/bench/mtls", authz: "/bench/authz", full: "/bench/full" };

export default function () {
  if (CFG === "cold") {
    const r = http.get(TARGET, { timeout: "120s", headers: __ENV.HOST ? { Host: __ENV.HOST } : {} });
    const ok = check(r, { "200": (x) => x.status === 200 });
    if (!ok) fails.add(1);
    e2e.add(r.timings.duration);
    return;
  }
  const h = { "content-type": "application/json" };
  let total = 0;
  if (CFG === "p0") h["x-api-key"] = P0KEY;
  if (CFG === "authz") h["authorization"] = `Bearer ${USER}`;
  if (CFG === "full") {
    const x = http.post(`${STS}/token`, {
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: USER, subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
      actor_token: ACTOR, actor_token_type: "urn:ietf:params:oauth:token-type:jwt",
      audience: PAYMENT_ID, scope: "payments:create",
    }, { tags: { step: "exchange" } });
    exchMs.add(x.timings.duration);
    total += x.timings.duration;
    if (!check(x, { "exchange 200": (r) => r.status === 200 })) { fails.add(1); return; }
    h["authorization"] = `Bearer ${x.json("access_token")}`;
  }
  const r = http.post(`${TARGET}${PATH[CFG]}`, BODY, { headers: h, tags: { step: "call" } });
  callMs.add(r.timings.duration);
  total += r.timings.duration;
  if (!check(r, { "200": (x) => x.status === 200 })) fails.add(1);
  e2e.add(total);
}

export function handleSummary(data) {
  const keep = {};
  for (const k of ["e2e_ms", "call_ms", "exchange_ms", "http_req_duration", "http_req_tls_handshaking",
                   "http_req_connecting", "http_req_failed", "op_failed", "iterations", "http_reqs", "checks",
                   "dropped_iterations"]) {
    if (data.metrics[k]) keep[k] = data.metrics[k].values;
  }
  return { "/work/summary.json": JSON.stringify({ cfg: CFG, rate: RATE, duration: DURATION, metrics: keep }) };
}
