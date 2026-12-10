"""trustkit — xác thực service-to-service cho nt2205.lab (GĐ3, Track C + D).

  spiffeid  SPIFFE ID, exact-match PeerPolicy, profile leaf X.509-SVID
  source    X.509-SVID / bundle / JWT-SVID từ Workload API (tự cập nhật khi xoay vòng)
  tls       SSLContext TLS 1.3 mTLS, kiểm exact SPIFFE ID ngay sau handshake, đổi context khi SVID mới
  certs     path validation X.509-SVID ở lớp ứng dụng (OpenSSL, name constraints)
  jwtsvid   xác minh JWT-SVID (ES256, kid, aud đơn, exp)
  httpsig   RFC 9421 + Content-Digest + JWT-SVID gắn với khóa SVID, nonce chống phát lại
  server    uvicorn trên listener mTLS, spiffe_peer trong request
  client    gọi route mTLS + ký request
"""
__version__ = "0.3.0"
