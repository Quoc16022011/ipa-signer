# syntax=docker/dockerfile:1
FROM python:3.11-slim AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tar xz-utils curl && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# zsign native Linux x86_64 (không dùng Wine)
ARG ZSIGN_ARCH=x86_64
RUN ZSIGN_URL="https://github.com/zhlynn/zsign/releases/latest/download/zsign-linux-${ZSIGN_ARCH}.tar.gz" \
    && curl -fsSL -o /tmp/zsign.tar.gz "$ZSIGN_URL" \
    && tar -xzf /tmp/zsign.tar.gz -C /tmp \
    && mkdir -p /app/tools/zsign \
    && cp /tmp/zsign /app/tools/zsign/zsign \
    && chmod +x /app/tools/zsign/zsign \
    && rm -f /tmp/zsign.tar.gz /tmp/zsign

FROM python:3.11-slim
WORKDIR /app
COPY --from=builder /install /usr/local
COPY --from=builder /app/tools/zsign/zsign /app/tools/zsign/zsign
COPY server.py ./
COPY static ./static
COPY dns.mobileconfig ./
COPY tools/restore_certs.py ./tools/
RUN chmod +x /app/tools/zsign/zsign && if ldd /app/tools/zsign/zsign 2>/dev/null | grep -q "not found"; then ldd /app/tools/zsign/zsign; exit 1; fi
ENV HOST=0.0.0.0 PORT=8787 SIGNED_TTL=900 ZSIGN_PATH=/app/tools/zsign/zsign PYTHONUNBUFFERED=1
EXPOSE 8787
CMD ["sh", "-c", "python tools/restore_certs.py && exec python server.py"]
