FROM debian:bookworm-slim AS builder

RUN apt-get update && apt-get install -y gcc make && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY src/ ./src/
COPY Makefile .
RUN make

FROM debian:bookworm-slim
COPY --from=builder /build/vuln-scanner /usr/local/bin/vuln-scanner

# CAP_NET_RAW required at runtime — pass via docker run --cap-add NET_RAW
ENTRYPOINT ["vuln-scanner"]
