# Go binaries (pin phiên bản)
FROM golang:1.24-bookworm AS tools
RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev && rm -rf /var/lib/apt/lists/*
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0 && \
    go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1 && \
    go install github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.8.0 && \
    go install github.com/projectdiscovery/httpx/cmd/httpx@v1.13.0 && \
    go install github.com/projectdiscovery/katana/cmd/katana@v1.9.0 && \
    go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1 && \
    go install github.com/projectdiscovery/tlsx/cmd/tlsx@v1.5.0 && \
    go install github.com/lc/gau/v2/cmd/gau@v2.2.4

FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends nmap libpcap0.8 ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=tools /go/bin/ /usr/local/bin/
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir . && nuclei -update-templates -silent || true
ENV RECONPILOT_HOME=/app/workspace
ENTRYPOINT ["reconpilot"]
CMD ["--help"]
