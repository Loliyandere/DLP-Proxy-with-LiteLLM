FROM python:3.11-slim

WORKDIR /app

# System deps (presidio/spacy build, lxml for docx, OpenCV runtime for EasyOCR).
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libgl1 \
    libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

# Python packages
COPY requirements.txt .
# CPU-only torch/torchvision FIRST: the default PyPI torch bundles multi-GB CUDA
# libraries we don't use (this is a CPU deployment). Installing the cpu wheels up
# front keeps the image small and lets EasyOCR reuse them.
RUN pip install --no-cache-dir torch torchvision --index-url https://download.pytorch.org/whl/cpu
RUN pip install --no-cache-dir -r requirements.txt

# spaCy model for Presidio (detection behaviour unchanged)
RUN python -m spacy download en_core_web_sm

# Pre-download EasyOCR (vi+en) models so the first request doesn't stall on a
# multi-second model download and there's no runtime network dependency.
RUN python -c "import easyocr; easyocr.Reader(['vi','en'], gpu=False)"

# Source
COPY . .

RUN mkdir -p logs

ENV PYTHONPATH=/app

# 4000 gateway front · 4111 litellm (internal) · 8000 DLP service · 9000 dashboard
EXPOSE 4000 4111 8000 9000

# One image, four roles. docker-compose overrides `command` per service.
# Default: the DLP Service.
CMD ["python", "-m", "dlp_service.app"]
