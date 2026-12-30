# Self-hosted BloodDesk unified Rendezvous + Relay server (`hbbs` + `hbbr` replacement).
# Build: docker build -t blooddesk-relay -f deploy/Dockerfile .
# Run:   docker run -d --restart unless-stopped -p 21116:21116 -e BDK_RELAY_KEY=change-me blooddesk-relay
FROM debian:trixie-slim
ARG BLOODDESK_VERSION=3.4.6
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL "https://github.com/Dafenxz0/blooddesk/releases/download/v${BLOODDESK_VERSION}/blooddesk-cli-linux-x86_64" -o /usr/local/bin/blooddesk \
    && chmod +x /usr/local/bin/blooddesk
ENV BDK_RELAY_PORT=21116
EXPOSE 21116
USER nobody
ENTRYPOINT ["/bin/sh", "-c", "exec /usr/local/bin/blooddesk server --port \"${BDK_RELAY_PORT}\""]
