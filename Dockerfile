# Super Gate with its three scanners. Each download is checked against the checksum of its maker.
FROM python:3.14-alpine

ARG TARGETARCH=amd64

# scripts/update-scanners.py writes these lines
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
ARG GRYPE_VERSION=0.124.0
ARG GRYPE_SHA256_AMD64=eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe
ARG GRYPE_SHA256_ARM64=aa47fcf12b17facbb55c7d620ce2eb819e2bc4a2fd3f1b5a67c416532cb5f145
ARG OSV_VERSION=2.8.0
ARG OSV_SHA256_AMD64=8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494
ARG OSV_SHA256_ARM64=ec0fa80a543d7d932b9dbc2e8dab5ccf683a10ca236dde51070509bb04a43f63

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

# Trivy by Aqua Security, Grype by Anchore, OSV-Scanner by Google
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) trivy_arch=64bit; trivy_sum=$TRIVY_SHA256_AMD64; grype_sum=$GRYPE_SHA256_AMD64; osv_sum=$OSV_SHA256_AMD64 ;; \
      arm64) trivy_arch=ARM64; trivy_sum=$TRIVY_SHA256_ARM64; grype_sum=$GRYPE_SHA256_ARM64; osv_sum=$OSV_SHA256_ARM64 ;; \
      *) echo "No scanners for $TARGETARCH"; exit 1 ;; \
    esac; \
    cd /tmp; \
    from=https://github.com; \
    apk add -q --no-cache --virtual .fetch curl; \
    get() { curl -fsSL --retry 3 -o "$1" "$2"; }; \
    get trivy.tgz "$from/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_Linux-$trivy_arch.tar.gz"; \
    get grype.tgz "$from/anchore/grype/releases/download/v$GRYPE_VERSION/grype_${GRYPE_VERSION}_linux_$TARGETARCH.tar.gz"; \
    get osv-scanner "$from/google/osv-scanner/releases/download/v$OSV_VERSION/osv-scanner_linux_$TARGETARCH"; \
    printf '%s  %s\n' "$trivy_sum" trivy.tgz "$grype_sum" grype.tgz "$osv_sum" osv-scanner | sha256sum -c -; \
    tar -xzf trivy.tgz -C /usr/local/bin trivy; \
    tar -xzf grype.tgz -C /usr/local/bin grype; \
    install -m 0755 osv-scanner /usr/local/bin/osv-scanner; \
    rm -f trivy.tgz grype.tgz osv-scanner; \
    apk del -q .fetch

COPY src/super_gate /app/super_gate
RUN printf '#!/bin/sh\nexec python3 -m super_gate "$@"\n' > /usr/local/bin/super-gate \
    && chmod 0755 /usr/local/bin/super-gate \
    && mkdir -p /data/tmp /data/cache /config /builds && chmod -R 0777 /data

LABEL org.opencontainers.image.title="Super Gate" \
      org.opencontainers.image.description="Checks every container update before it is installed" \
      org.opencontainers.image.source="https://github.com/superloomdev/super-gate" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="Superloom"

VOLUME /data
HEALTHCHECK --interval=60s --timeout=10s --start-period=30s CMD ["python3", "-m", "super_gate", "health"]
ENTRYPOINT ["python3", "-m", "super_gate"]
CMD ["serve"]
