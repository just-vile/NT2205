# syntax=docker/dockerfile:1
# GĐ3 — image của order-svc, payment-svc, report-svc, gateway: cùng lớp base (Python + trustkit), mỗi service
# một lớp app.py riêng nên mỗi image một digest riêng (selector k8s:container-image của SPIRE phân biệt được).
#   docker build --target test .                                   # pytest trustkit trên Linux (OpenSSL 3.5, memfd)
#   docker build --target service --build-arg SERVICE=payment-svc . # image service
# Base ghim theo digest (python:3.12-slim, 2026-11-24). Không có secret nào trong image (AT-14).
FROM python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/opt/trustkit
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt \
    && python -c "import ssl; print(ssl.OPENSSL_VERSION)"
COPY trustkit/trustkit /opt/trustkit/trustkit
RUN python -c "import trustkit.service, trustkit.cli"

FROM base AS test
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN pip install --no-cache-dir pytest==9.2.0
COPY trustkit/tests /opt/trustkit/tests
COPY trustkit/pyproject.toml /opt/trustkit/pyproject.toml
WORKDIR /opt/trustkit
RUN python -c "import ssl, os; print(ssl.OPENSSL_VERSION, 'memfd' if hasattr(os, 'memfd_create') else 'no-memfd')" \
    && python -m pytest -q -p no:cacheprovider tests | tee /pytest.txt

FROM base AS service
ARG SERVICE
LABEL org.opencontainers.image.source="https://github.com/just-vile/NT2205" \
      org.opencontainers.image.description="nt2205 GĐ3 ${SERVICE} (trustkit: mTLS SPIFFE + RFC 9421)"
COPY ${SERVICE}/app.py /app/app.py
ENV SERVICE=${SERVICE}
USER 10001:10001
EXPOSE 8080 8443
ENTRYPOINT ["python", "/app/app.py"]
