FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN groupadd --system edr && useradd --system --gid edr --home-dir /app edr

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY --chown=edr:edr . .
RUN mkdir -p /app/data /app/logs /app/quarantine_storage \
    && chown -R edr:edr /app/data /app/logs /app/quarantine_storage

USER edr
EXPOSE 5000
VOLUME ["/app/data", "/app/logs", "/app/quarantine_storage"]

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/api/health', timeout=3)"

CMD ["python", "main.py", "dashboard"]
