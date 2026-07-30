FROM python:3.11-slim
WORKDIR /app
COPY . /app
ENV EDR_HOST=0.0.0.0 EDR_PORT=8765 EDR_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/health')"
CMD ["python", "main.py"]
