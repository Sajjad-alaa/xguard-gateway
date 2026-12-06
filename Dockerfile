# syntax=docker/dockerfile:1
#
# XGuard Gateway container image.
#
# Build from a checkout with submodules (`git submodule update --init`):
#   docker build -t ghcr.io/sajjad-alaa/xguard-gateway:2.2.0 .
#
# The gateway manages a WireGuard interface, routes and nftables rules, so it runs as root
# inside the container and needs:
#   - the NET_ADMIN capability (`cap_add: [NET_ADMIN]`; no --privileged needed),
#   - IP forwarding in its network namespace (`sysctls: net.ipv4.ip_forward=1`, and
#     `net.ipv6.conf.all.forwarding=1` for IPv6 locations),
#   - the host kernel's WireGuard module (Linux 5.6+), or XGUARD_USERSPACE=true plus
#     /dev/net/tun for userspace WireGuard.
#   - the nftables modules it uses loaded on the host (a container cannot load them):
#     modprobe -a nft_masq nft_nat nft_ct nft_reject_inet   (persist in /etc/modules-load.d/).
#     Without nft_masq, masquerading fails with "Could not process rule: No such file or
#     directory".
# Persist /etc/xguard/certs (adoption token, gRPC certificates).

# Keep the builder on the same Debian release as the runtime image (glibc).
ARG RUST_IMAGE=public.ecr.aws/docker/library/rust:1.100-trixie
ARG RUNTIME_IMAGE=public.ecr.aws/docker/library/debian:13-slim

### Rust toolchain with cargo-chef ###########################################
FROM ${RUST_IMAGE} AS chef
WORKDIR /build
RUN apt-get update && \
    apt-get -y install --no-install-recommends protobuf-compiler libprotobuf-dev libudev-dev && \
    rm -rf /var/lib/apt/lists/*
RUN cargo install --locked cargo-chef --version 0.1.78

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY proto proto
RUN cargo chef prepare --recipe-path recipe.json

### Build ####################################################################
FROM chef AS builder
COPY --from=planner /build/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json

# Git commit for the version string. Read from .git when empty.
ARG VERGEN_GIT_SHA=""
COPY Cargo.toml Cargo.lock build.rs ./
COPY src src
COPY proto proto
# vergen reads the commit from .git. A git worktree's .git is a file that points outside the
# build context; then pass VERGEN_GIT_SHA (else "unknown" is used).
COPY .git .git
RUN test -n "$(ls -A proto)" || \
      { echo "proto/ is empty: run 'git submodule update --init' first" >&2; exit 1; }
RUN if [ -z "${VERGEN_GIT_SHA}" ]; then \
        if [ -f .git ]; then export VERGEN_GIT_SHA=unknown; else unset VERGEN_GIT_SHA; fi; \
    fi && \
    cargo build --release --locked --bin xguard-gateway && \
    cp target/release/xguard-gateway /build/xguard-gateway

### Runtime ##################################################################
FROM ${RUNTIME_IMAGE} AS runtime
ARG XGUARD_BUILD_VERSION=""
ARG VERGEN_GIT_SHA=""
LABEL org.opencontainers.image.title="XGuard Gateway" \
      org.opencontainers.image.description="XGuard Gateway: WireGuard VPN gateway with nftables firewall" \
      org.opencontainers.image.source="https://github.com/Sajjad-alaa/xguard-gateway" \
      org.opencontainers.image.url="https://github.com/Sajjad-alaa/xguard-gateway" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.vendor="XGuard" \
      org.opencontainers.image.version="${XGUARD_BUILD_VERSION}" \
      org.opencontainers.image.revision="${VERGEN_GIT_SHA}"

# OS security updates are applied on every build (the CI workflow does not cache this stage).
# nftables: the firewall is applied with `nft -j -f -`. iproute2, iptables and wireguard-tools
# are for PRE_UP/POST_UP hooks and troubleshooting (`wg show`).
RUN apt-get update -y && apt-get upgrade -y && \
    apt-get -y --no-install-recommends install ca-certificates nftables iproute2 iptables \
      wireguard-tools && \
    rm -rf /var/lib/apt/lists/* && \
    install -d -m 0700 /etc/xguard /etc/xguard/certs

COPY --from=builder /build/xguard-gateway /usr/local/bin/xguard-gateway

# 50066: gRPC from Core (adoption, then mutual TLS). 51820/udp: WireGuard (the port is set
# per location in Core). The health endpoint is served only when HEALTH_PORT is set; it
# answers 200 once the gateway is connected to Core and 503 before.
EXPOSE 50066/tcp 51820/udp
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD ["bash", "-c", "[ -z \"${HEALTH_PORT}\" ] || { exec 3<>/dev/tcp/127.0.0.1/${HEALTH_PORT} && printf 'GET /health HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && head -n1 <&3 | grep -q ' 200 '; }"]
ENTRYPOINT ["/usr/local/bin/xguard-gateway"]
