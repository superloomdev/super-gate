# Super Gate with its scanners. Each download is checked against the checksum of its maker.
FROM python:3.15-alpine

ARG TARGETARCH=amd64

# scripts/update-versions.py writes the versions and checksums
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
ARG GRYPE_VERSION=0.124.0
ARG GRYPE_SHA256_AMD64=eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe
ARG GRYPE_SHA256_ARM64=aa47fcf12b17facbb55c7d620ce2eb819e2bc4a2fd3f1b5a67c416532cb5f145
ARG SYFT_VERSION=1.58.0
ARG SYFT_SHA256_AMD64=8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8
ARG SYFT_SHA256_ARM64=3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2
ARG OSV_VERSION=2.8.1
ARG OSV_SHA256_AMD64=57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f
ARG OSV_SHA256_ARM64=883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app \
    DATA_DIR=/data \
    HOME=/data/cache \
    TMPDIR=/data/tmp \
    TRIVY_CACHE_DIR=/data/cache/trivy \
    GRYPE_DB_CACHE_DIR=/data/cache/grype \
    GRYPE_CHECK_FOR_APP_UPDATE=false

RUN apk upgrade --no-cache && apk add --no-cache ca-certificates tzdata

# Trivy by Aqua Security, Grype and Syft by Anchore, OSV-Scanner by Google
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) trivy_arch=64bit; trivy_sum=$TRIVY_SHA256_AMD64; grype_sum=$GRYPE_SHA256_AMD64; syft_sum=$SYFT_SHA256_AMD64; osv_sum=$OSV_SHA256_AMD64 ;; \
      arm64) trivy_arch=ARM64; trivy_sum=$TRIVY_SHA256_ARM64; grype_sum=$GRYPE_SHA256_ARM64; syft_sum=$SYFT_SHA256_ARM64; osv_sum=$OSV_SHA256_ARM64 ;; \
      *) echo "No scanners for $TARGETARCH"; exit 1 ;; \
    esac; \
    cd /tmp; \
    from=https://github.com; \
    apk add -q --no-cache --virtual .fetch curl; \
    get() { curl -fsSL --retry 3 -o "$1" "$2"; }; \
    get trivy.tgz "$from/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_Linux-$trivy_arch.tar.gz"; \
    get grype.tgz "$from/anchore/grype/releases/download/v$GRYPE_VERSION/grype_${GRYPE_VERSION}_linux_$TARGETARCH.tar.gz"; \
    get syft.tgz "$from/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_linux_$TARGETARCH.tar.gz"; \
    get osv-scanner "$from/google/osv-scanner/releases/download/v$OSV_VERSION/osv-scanner_linux_$TARGETARCH"; \
    printf '%s  %s\n' "$trivy_sum" trivy.tgz "$grype_sum" grype.tgz "$syft_sum" syft.tgz "$osv_sum" osv-scanner | sha256sum -c -; \
    tar -xzf trivy.tgz -C /usr/local/bin trivy; \
    tar -xzf grype.tgz -C /usr/local/bin grype; \
    tar -xzf syft.tgz -C /usr/local/bin syft; \
    install -m 0755 osv-scanner /usr/local/bin/osv-scanner; \
    rm -f trivy.tgz grype.tgz syft.tgz osv-scanner; \
    apk del -q .fetch

COPY src/super_gate /app/super_gate
RUN printf '#!/bin/sh\nexec python3 -m super_gate "$@"\n' > /usr/local/bin/super-gate \
    && chmod 0755 /usr/local/bin/super-gate \
    && mkdir -p /data/tmp /data/cache /config && chmod -R 0777 /data

LABEL org.opencontainers.image.title="Super Gate" \
      org.opencontainers.image.description="A security gate for container updates" \
      org.opencontainers.image.source="https://github.com/superloomdev/super-gate" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="Superloom"

VOLUME /data
HEALTHCHECK --interval=60s --timeout=10s --start-period=30s CMD ["python3", "-m", "super_gate", "health"]
ENTRYPOINT ["python3", "-m", "super_gate"]
CMD ["serve"]
