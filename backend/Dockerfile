FROM golang:1.23-bookworm AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN go build -o server .

FROM debian:bookworm-slim

# Headless Chromium only: no Xvfb / VNC / noVNC needed any more.
# curl is used by the compose healthcheck.
RUN apt-get update && apt-get install -y --no-install-recommends \
    chromium \
    fonts-liberation \
    ca-certificates \
    curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /root/

COPY --from=builder /app/server .

ENV CHROMIUM_PATH=/usr/bin/chromium
ENV PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1
# Max concurrent browser sessions (one Chromium each)
ENV MAX_SESSIONS=4

# Installs the Playwright driver used by playwright-go (playwright-core from npm +
# Node.js from nodejs.org). Needs internet access at build time.
RUN ./server --pw-install

EXPOSE 8030

CMD ["./server"]