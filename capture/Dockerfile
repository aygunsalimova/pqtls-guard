FROM debian:trixie-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends tcpdump && \
    rm -rf /var/lib/apt/lists/*

CMD ["tcpdump", "-D"]
