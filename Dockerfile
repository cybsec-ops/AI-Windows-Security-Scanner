FROM python:3.11.9-slim-bookworm AS builder
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /build
COPY requirements.txt .
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --requirement requirements.txt

FROM python:3.11.9-slim-bookworm AS runtime
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EDR_HOST=0.0.0.0 \
    EDR_PORT=8765 \
    EDR_DATA_DIR=/data
RUN groupadd --system --gid 10001 edr && useradd --system --uid 10001 --gid edr --home /nonexistent edr
COPY --from=builder /opt/venv /opt/venv
WORKDIR /app
COPY --chown=edr:edr edr_ai edr_ai
COPY --chown=edr:edr gui gui
COPY --chown=edr:edr ml ml
COPY --chown=edr:edr main.py .
RUN mkdir /data && chown edr:edr /data
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/health', timeout=2)"
STOPSIGNAL SIGTERM
CMD ["python", "main.py"]
