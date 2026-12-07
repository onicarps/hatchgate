FROM python:3.12-slim

RUN groupadd --gid 10001 hatchgate \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/hatchgate hatchgate \
    && mkdir -p /var/lib/hatchgate \
    && chown -R 10001:10001 /var/lib/hatchgate

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir .

USER 10001:10001
WORKDIR /var/lib/hatchgate
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=3)"

CMD ["hatchgate", "serve", "--config", "/var/lib/hatchgate/gateway.yaml"]
