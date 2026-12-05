FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        python3 \
        openssl \
        ca-certificates && \
    rm -rf /var/lib/apt/lists/*

RUN python3 --version && openssl version

WORKDIR /app

COPY benign.py /app/benign.py
COPY concurrent_client.py /app/concurrent_client.py
COPY abandon.py /app/abandon.py

CMD ["python3", "/app/benign.py"]
