-- GĐ5 — CSDL `shop` của kiến trúc mới + role cho Vault Database engine. Chạy lại được nhiều lần (idempotent).
-- Chạy bằng superuser `postgres` qua socket cục bộ trong pod pg-1 (vault/vault.sh setup → kubectl exec psql).
--
-- Mô hình quyền (SR-08, least privilege theo service):
--   shop_owner   NOLOGIN  sở hữu schema/bảng/view; không ai đăng nhập bằng nó.
--   payment_rw   NOLOGIN  nhóm của user động payment-svc: SELECT, INSERT shop.payments; UPDATE chỉ 3 cột bọc khóa
--                         (wdek, kek_version, rewrapped_at — Job xoay KEK); không DELETE; không đọc orders.
--   order_rw     NOLOGIN  nhóm của user động order-svc: SELECT, INSERT shop.orders; không đọc payments.
--   report_ro    NOLOGIN  nhóm của user động report-svc: chỉ SELECT 2 view tổng hợp; không đọc bảng gốc.
--   vault_admin  LOGIN    tài khoản Vault dùng để tạo/thu hồi user động: CREATEROLE + ADMIN trên 3 nhóm trên +
--                         pg_signal_backend (cắt kết nối khi thu hồi lease). Mật khẩu: đặt lúc bootstrap rồi Vault
--                         xoay ngay (database/rotate-root) → không người/không file nào biết mật khẩu hiện tại.
-- User động do Vault tạo: CREATE ROLE "v-<role>-<random>-<unix>" LOGIN PASSWORD … VALID UNTIL <hết lease> IN ROLE <nhóm>.
\set ON_ERROR_STOP on

DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'shop_owner') THEN CREATE ROLE shop_owner NOLOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'payment_rw') THEN CREATE ROLE payment_rw NOLOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'order_rw') THEN CREATE ROLE order_rw NOLOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'report_ro') THEN CREATE ROLE report_ro NOLOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'vault_admin') THEN
    CREATE ROLE vault_admin LOGIN CREATEROLE NOCREATEDB NOSUPERUSER CONNECTION LIMIT 10;
  END IF;
END $$;
ALTER ROLE vault_admin LOGIN CREATEROLE NOCREATEDB NOSUPERUSER NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 10;
-- PostgreSQL 16+: CREATEROLE chỉ cấp được nhóm mà nó có ADMIN OPTION.
GRANT payment_rw, order_rw, report_ro TO vault_admin WITH ADMIN OPTION;
GRANT pg_signal_backend TO vault_admin;

SELECT 'CREATE DATABASE shop OWNER shop_owner' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'shop')\gexec
REVOKE ALL ON DATABASE shop FROM PUBLIC;
GRANT CONNECT ON DATABASE shop TO payment_rw, order_rw, report_ro, vault_admin;

\connect shop
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS shop AUTHORIZATION shop_owner;
REVOKE ALL ON SCHEMA shop FROM PUBLIC;
SET ROLE shop_owner;

-- Thanh toán: cột rõ cho định tuyến/kiểm toán; dữ liệu nhạy cảm chỉ ở dạng ciphertext (envelope, M11).
CREATE TABLE IF NOT EXISTS shop.payments (
  payment_id      text PRIMARY KEY CHECK (payment_id ~ '^p-[0-9a-f]{16}$'),
  tenant          text NOT NULL CHECK (tenant ~ '^[A-Za-z0-9._:@-]{1,64}$'),
  order_id        text NOT NULL,
  actor           text NOT NULL,                       -- SPIFFE ID bên gọi thay mặt người dùng (act.sub)
  delegation_jti  text NOT NULL UNIQUE,                -- token ủy quyền chỉ dùng MỘT lần, mọi replica (GĐ4 §10)
  policy_version  text NOT NULL,
  trace_id        text,
  alg             text NOT NULL CHECK (alg = 'A256GCM'),
  aad_version     text NOT NULL CHECK (aad_version = 'v1'),
  nonce           bytea NOT NULL CHECK (octet_length(nonce) = 12),
  ct              bytea NOT NULL,                      -- AES-256-GCM(DEK, nonce, {amount,currency,user,subject}, AAD) ‖ tag
  wdek            text NOT NULL CHECK (wdek ~ '^vault:v[0-9]+:'),  -- DEK bọc bằng payments-kek (derived, context = AAD)
  kek_version     integer NOT NULL CHECK (kek_version >= 1),
  created_at      timestamptz NOT NULL DEFAULT now(),
  created_by      text NOT NULL DEFAULT current_user,  -- user DB động đã ghi (thế hệ credential)
  rewrapped_at    timestamptz
);
CREATE INDEX IF NOT EXISTS payments_kek_version ON shop.payments (kek_version);

CREATE TABLE IF NOT EXISTS shop.orders (
  order_id   text PRIMARY KEY CHECK (order_id ~ '^o-[0-9a-f]{12}$'),
  tenant     text NOT NULL,
  subject    text NOT NULL,
  doc        jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by text NOT NULL DEFAULT current_user
);

-- View tổng hợp cho report-svc: chạy với quyền của chủ view (shop_owner), không lộ ciphertext/wdek/subject.
CREATE OR REPLACE VIEW shop.payments_daily WITH (security_barrier) AS
  SELECT tenant, date_trunc('day', created_at)::date AS day, count(*) AS payments,
         count(DISTINCT actor) AS actors, min(kek_version) AS min_kek_version, max(kek_version) AS max_kek_version
  FROM shop.payments GROUP BY 1, 2;
CREATE OR REPLACE VIEW shop.orders_daily WITH (security_barrier) AS
  SELECT tenant, date_trunc('day', created_at)::date AS day, count(*) AS orders,
         count(*) FILTER (WHERE (doc->>'payment_status') = '201') AS paid
  FROM shop.orders GROUP BY 1, 2;

REVOKE ALL ON ALL TABLES IN SCHEMA shop FROM PUBLIC;
GRANT USAGE ON SCHEMA shop TO payment_rw, order_rw, report_ro;
REVOKE ALL ON shop.payments, shop.orders, shop.payments_daily, shop.orders_daily FROM payment_rw, order_rw, report_ro;
GRANT SELECT, INSERT ON shop.payments TO payment_rw;
GRANT UPDATE (wdek, kek_version, rewrapped_at) ON shop.payments TO payment_rw;
GRANT SELECT, INSERT ON shop.orders TO order_rw;
GRANT SELECT ON shop.payments_daily, shop.orders_daily TO report_ro;
-- Di trú (idempotent): đơn tạo trước bản sửa order-svc từng chép nguyên phản hồi payment-svc (amount/currency/
-- user/subject) vào doc → chỉ giữ tham chiếu thanh toán; dữ liệu thanh toán chỉ còn trong shop.payments (envelope).
UPDATE shop.orders SET doc = jsonb_set(doc, '{payment}', jsonb_strip_nulls(jsonb_build_object(
         'payment_id', doc->'payment'->'payment_id', 'created_at', doc->'payment'->'created_at',
         'policy_version', doc->'payment'->'policy_version', 'kek_version', doc->'payment'->'storage'->'kek_version')))
 WHERE doc->'payment' ?| array['amount','currency','user','subject'];
RESET ROLE;

-- In trạng thái quyền (bằng chứng)
SELECT r.rolname AS role, r.rolcanlogin AS login, r.rolcreaterole AS createrole, r.rolsuper AS super,
       array_to_string(ARRAY(SELECT b.rolname FROM pg_auth_members m JOIN pg_roles b ON m.roleid = b.oid
                              WHERE m.member = r.oid ORDER BY 1), ',') AS member_of
FROM pg_roles r WHERE r.rolname IN ('shop_owner','payment_rw','order_rw','report_ro','vault_admin') ORDER BY 1;
SELECT grantee, table_name, string_agg(privilege_type, ',' ORDER BY privilege_type) AS privileges
FROM information_schema.role_table_grants
WHERE table_schema = 'shop' AND grantee IN ('payment_rw','order_rw','report_ro') GROUP BY 1, 2 ORDER BY 1, 2;
SELECT grantee, column_name, privilege_type FROM information_schema.column_privileges
WHERE table_schema = 'shop' AND grantee = 'payment_rw' AND privilege_type = 'UPDATE' ORDER BY 2;
