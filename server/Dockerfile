
FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        nginx \
        openssl \
        ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Display installed software versions during image build
RUN openssl version && nginx -v

EXPOSE 80 443

CMD ["nginx", "-g", "daemon off;"]
