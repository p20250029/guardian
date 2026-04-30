FROM python:3.11-slim

# Install iptables, netfilter queue C bindings, scapy deps, and openssl
RUN apt-get update && apt-get install -y \
    iptables \
    libnetfilter-queue-dev \
    gcc \
    python3-dev \
    openssl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install pip requirements
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Ensure entrypoint is executable
RUN chmod +x entrypoint.sh

# Pre-generate the TLS self-signed cert so the proxy always starts with HTTPS
RUN openssl req -x509 -newkey rsa:2048 \
    -keyout /app/stub_key.pem \
    -out /app/stub_cert.pem \
    -sha256 -days 3650 -nodes \
    -subj "/C=US/ST=NetworkSec/L=Guardian/O=Guardian/CN=localhost"

# Web server port
EXPOSE 80

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["python3", "main.py"]
