# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# `arp` and `netstat` for passive observation. No capture tooling is installed:
# the monitor reads counters and caches, it never touches packet payloads.
RUN apt-get update \
 && apt-get install -y --no-install-recommends net-tools iproute2 \
 && rm -rf /var/lib/apt/lists/*

COPY network-monitor/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY network-monitor/ ./

RUN useradd --create-home --uid 10002 monitor && chown -R monitor:monitor /app
USER monitor

CMD ["python", "-m", "monitor.main"]
