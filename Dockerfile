FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    iptables \
    sudo \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml .
COPY nexus/ ./nexus/
COPY scripts/ ./scripts/

RUN pip install --no-cache-dir -e .

EXPOSE 8000

CMD ["uvicorn", "nexus.api.server:app", "--host", "0.0.0.0", "--port", "8000"]
