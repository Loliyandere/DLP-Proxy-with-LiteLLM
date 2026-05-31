FROM python:3.11-slim

WORKDIR /app

# Cài dependencies hệ thống
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Cài Python packages
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Download spacy model (cho Presidio)
RUN python -m spacy download en_core_web_sm

# Copy toàn bộ source
COPY . .

# Tạo thư mục log
RUN mkdir -p logs

ENV PYTHONPATH=/app

EXPOSE 8080 9000

# confdir matches the ./certs volume mount in docker-compose so the mitmproxy CA
# persists across rebuilds (running as root, $HOME/.mitmproxy would be /root/...,
# which the volume does NOT cover — pin it explicitly here).
CMD ["mitmdump", \
     "--listen-host", "0.0.0.0", \
     "--listen-port", "8080", \
     "--set", "confdir=/home/mitmproxy/.mitmproxy", \
     "-s", "addons/dlp_addon.py"]