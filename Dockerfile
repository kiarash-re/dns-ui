# DNS-UI image: the release binary (static, no libc needed) on Alpine, with nftables,
# iproute2, wireguard-tools, and ethtool for Layer 4, GRE, and WatTunnel WireGuard networking.
# It runs with the host's network (see compose.yaml). The workflow in .github/workflows builds
# it from the release files in dist/:
#   docker buildx build --platform linux/amd64,linux/arm64 -t ghcr.io/kiarash-re/dns-ui:vX.Y.Z .
FROM alpine:3
RUN apk add --no-cache nftables iproute2 wireguard-tools ethtool ca-certificates tzdata
ARG TARGETARCH
COPY --chmod=755 dist/dns-ui-linux-${TARGETARCH} /usr/local/bin/dns-ui
# updates come as a new image, and there is no systemd: DNS-UI adapts to both
ENV DNS_UI_DOCKER=1
VOLUME /etc/dns-ui
LABEL org.opencontainers.image.source="https://github.com/kiarash-re/dns-ui" \
      org.opencontainers.image.description="Smart DNS server and web panel" \
      org.opencontainers.image.licenses="LicenseRef-PolyForm-Perimeter-1.0.1"
ENTRYPOINT ["dns-ui"]
CMD ["run"]
