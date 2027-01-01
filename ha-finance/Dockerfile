FROM docker.io/library/python:3.12-slim-bookworm

LABEL org.opencontainers.image.title="ha-finance" \
      org.opencontainers.image.description="Strictly read-only Home Assistant financial ingestion App" \
      org.opencontainers.image.source="https://github.com/r4nt/ha-finance"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HA_FINANCE_DATA_DIR=/data

WORKDIR /srv/ha-finance

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /srv/ha-finance/requirements.txt
RUN pip install --upgrade pip && pip install -r /srv/ha-finance/requirements.txt

COPY app /srv/ha-finance/app
COPY run.sh /srv/ha-finance/run.sh
RUN chmod +x /srv/ha-finance/run.sh

EXPOSE 8099 8080

ENTRYPOINT ["/srv/ha-finance/run.sh"]
