# PARALLAX Linux Container — Zero-Config Deployment with Native OSINT CLIs & Web UI
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PARALLAX_HOST=0.0.0.0 \
    PARALLAX_PORT=8765 \
    PARALLAX_TOOL_LISTS_DIR=. \
    TZ=UTC \
    GOPATH=/opt/go \
    PATH="/opt/go/bin:${PATH}"

WORKDIR /app

# Core native Linux POSIX / forensics / media utilities + Go toolchain for Go OSINT binaries
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    whois \
    dnsutils \
    libimage-exiftool-perl \
    file \
    binutils \
    ffmpeg \
    golang-go \
    libyara-dev \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Build lightweight Go OSINT CLIs cleanly inside /opt/go/bin
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    && go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
    && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
    && go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest \
    && go install github.com/tomnomnom/assetfinder@latest \
    && go install github.com/tomnomnom/waybackurls@latest \
    && go install github.com/tomnomnom/httprobe@latest \
    && go install github.com/ffuf/ffuf/v2@latest \
    && go clean -cache -modcache

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r /app/requirements.txt

COPY . /app
RUN mkdir -p /app/runs && cp -n /app/.env.example /app/.env || true

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8765/api/health || exit 1

CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8765"]
