FROM python:3.11-slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt


FROM python:3.11-slim-bookworm AS nuclei-downloader

ARG TARGETARCH=arm64

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    unzip \
    && rm -rf /var/lib/apt/lists/*

RUN NUCLEI_VERSION=3.2.4 && \
    curl -sSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip" -o /tmp/nuclei.zip && \
    unzip /tmp/nuclei.zip -d /tmp && \
    chmod +x /tmp/nuclei && \
    mv /tmp/nuclei /usr/local/bin/nuclei

RUN mkdir -p /opt/nuclei-templates && \
    curl -sSL "https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip" -o /tmp/templates.zip && \
    unzip /tmp/templates.zip -d /tmp && \
    mv /tmp/nuclei-templates-main/* /opt/nuclei-templates/


FROM python:3.11-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    dnsutils \
    nmap \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

COPY --from=nuclei-downloader /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=nuclei-downloader /opt/nuclei-templates /opt/nuclei-templates

RUN groupadd --gid 1000 scanner && \
    useradd --uid 1000 --gid 1000 --shell /bin/false --create-home scanner

RUN chown -R scanner:scanner /opt/nuclei-templates

COPY --from=builder /opt/venv /opt/venv

ENV PATH="/opt/venv/bin:$PATH"
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app
ENV NUCLEI_TEMPLATES=/opt/nuclei-templates

WORKDIR /app

RUN mkdir -p /app/output && chown -R scanner:scanner /app

COPY --chown=scanner:scanner ./src /app

USER scanner:scanner

ENTRYPOINT ["python", "/app/__main__.py"]
