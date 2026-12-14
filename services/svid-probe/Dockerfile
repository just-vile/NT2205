# Identity probe GĐ2 (một image cho cả 5 service; danh tính do service account + selector quyết định, không do image).
# Build trên laptop, nạp vào containerd của wk-01 và wk-02 qua SSH:  bash scripts/gd2.sh image
# Tên dev.local/...: Knative không phân giải tag qua registry cho miền dev.local (registries-skipping-tag-resolving).
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && python -c "import spiffe, cryptography, jwt"
COPY probe.py .
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python", "/app/probe.py"]
