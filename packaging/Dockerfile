# Optional Sentinel container image (not part of the primary install path).
#
# Multi-stage: the builder validates the shipped release tarball (sidecar,
# archive members, SHA256SUMS, version, embedded WebUI, config check) and
# stages only binary/config/scripts/docs; the final image copies those paths
# and contains no tarball, sidecar or build sources.
#
# Build from the repository root after scripts/package.sh:
#   scripts/package.sh
#   version="$(sed -n '/^\[workspace\.package\]/,/^\[/ s/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n1)"
#   DOCKER_BUILDKIT=1 docker build -f packaging/Dockerfile \
#       --build-arg SENTINEL_VERSION="${version}" \
#       --build-arg SENTINEL_TARBALL="sentinel-${version}-linux-x86_64.tar.gz" \
#       --build-arg SENTINEL_REVISION="${SENTINEL_BUILD_COMMIT:-unknown}" \
#       -t "sentinel:${version}" .
#
# Verified scope: image build/inspect, non-root user, --version/config check,
# health-check command and final-image contents; a full ClickHouse + Suricata
# service chain is not covered by packaging checks.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS builder

ARG SENTINEL_VERSION=1.0.0
ARG SENTINEL_TARBALL=sentinel-1.0.0-linux-x86_64.tar.gz

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY scripts/lib/archive_check.py /tmp/archive_check.py
COPY target/dist/${SENTINEL_TARBALL} /tmp/dist/${SENTINEL_TARBALL}
COPY target/dist/${SENTINEL_TARBALL}.sha256 /tmp/dist/${SENTINEL_TARBALL}.sha256

RUN set -eu; \
    cd /tmp/dist; \
    test -f "${SENTINEL_TARBALL}"; \
    test -f "${SENTINEL_TARBALL}.sha256"; \
    python3 -c 'import hashlib,os,re,sys; tar,side=sys.argv[1:3]; lines=open(side,"rb").read().decode("utf-8").splitlines(); assert len(lines)==1; m=re.fullmatch(r"([0-9a-f]{64})  (.+)",lines[0]); assert m is not None and m.group(2)==os.path.basename(tar); assert hashlib.sha256(open(tar,"rb").read()).hexdigest()==m.group(1)' "${SENTINEL_TARBALL}" "${SENTINEL_TARBALL}.sha256"; \
    python3 /tmp/archive_check.py "${SENTINEL_TARBALL}"; \
    name="${SENTINEL_TARBALL%.tar.gz}"; \
    mkdir -p /tmp/pkg; \
    tar --no-same-owner -xzf "${SENTINEL_TARBALL}" -C /tmp/pkg; \
    pkg="/tmp/pkg/${name}"; \
    test -d "${pkg}"; \
    ( cd "${pkg}" && sha256sum -c --strict SHA256SUMS >/dev/null ); \
    test "$("${pkg}/bin/sentinel" --version)" = "sentinel ${SENTINEL_VERSION}"; \
    python3 -c 'import json,sys; m=json.load(open(sys.argv[1])); assert m["package"]["version"]==sys.argv[2] and m["sentinel"]["version"]==sys.argv[2]' "${pkg}/manifest.json" "${SENTINEL_VERSION}"; \
    token="$(grep -oE '_app/immutable/[A-Za-z0-9._/-]+\.js' "${pkg}/manifest.json" | head -n 1)"; \
    test -n "${token}"; \
    grep -a -F -q -- "${token}" "${pkg}/bin/sentinel"; \
    if grep -a -F -q -- 'NO_WEB_BUILD' "${pkg}/bin/sentinel"; then \
        echo "binary contains NO_WEB_BUILD placeholder" >&2; exit 1; \
    fi; \
    "${pkg}/bin/sentinel" --config "${pkg}/etc/sentinel/sentinel.toml" config check; \
    mkdir -p /outfs/usr/bin /outfs/usr/lib/sentinel/scripts /outfs/usr/share/sentinel \
        /outfs/usr/share/doc/sentinel /outfs/etc/sentinel; \
    install -m 0755 "${pkg}/bin/sentinel" /outfs/usr/bin/sentinel; \
    sed -e 's/^bind = "127\.0\.0\.1:8080"/bind = "0.0.0.0:8080"/' \
        "${pkg}/etc/sentinel/sentinel.toml" > /outfs/etc/sentinel/sentinel.toml; \
    grep -Fxq 'bind = "0.0.0.0:8080"' /outfs/etc/sentinel/sentinel.toml; \
    if grep -Fxq 'bind = "127.0.0.1:8080"' /outfs/etc/sentinel/sentinel.toml; then \
        echo "bind replacement failed" >&2; exit 1; \
    fi; \
    "${pkg}/bin/sentinel" --config /outfs/etc/sentinel/sentinel.toml config check; \
    chmod 0640 /outfs/etc/sentinel/sentinel.toml; \
    cp -a "${pkg}/share/sentinel/scripts/." /outfs/usr/lib/sentinel/scripts/; \
    cp -a "${pkg}/share/sentinel/rules" "${pkg}/share/sentinel/suricata" /outfs/usr/share/sentinel/; \
    cp -a "${pkg}/share/doc/sentinel/." /outfs/usr/share/doc/sentinel/; \
    rm -rf /tmp/dist /tmp/pkg /tmp/archive_check.py

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ARG SENTINEL_VERSION=1.0.0
ARG SENTINEL_REVISION=unknown
ARG SENTINEL_SOURCE="https://github.com/GloamingCN/Sentinel"

LABEL org.opencontainers.image.title="Sentinel" \
      org.opencontainers.image.description="Sentinel passive IDS control plane" \
      org.opencontainers.image.version="${SENTINEL_VERSION}" \
      org.opencontainers.image.revision="${SENTINEL_REVISION}" \
      org.opencontainers.image.source="${SENTINEL_SOURCE}" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends passwd ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system sentinel-capture \
    && groupadd --system sentinel \
    && useradd --system --gid sentinel --no-create-home --shell /usr/sbin/nologin sentinel \
    && install -d -o root -g sentinel-capture -m 0750 /etc/sentinel \
    && install -d -o sentinel -g sentinel -m 0750 /var/lib/sentinel /var/log/sentinel \
    && install -d -o sentinel -g sentinel -m 0750 /var/lib/sentinel/pcap \
    && install -d -o sentinel -g sentinel-capture -m 0770 /var/lib/sentinel/pcap/ring \
    && install -d -o sentinel -g sentinel-capture -m 0750 /run/sentinel \
    && install -d -o root -g root -m 0755 /usr/lib/sentinel/scripts \
        /usr/share/sentinel /usr/share/doc/sentinel

COPY --from=builder /outfs/usr/bin/sentinel /usr/bin/sentinel
COPY --from=builder /outfs/etc/sentinel/sentinel.toml /etc/sentinel/sentinel.toml
COPY --from=builder /outfs/usr/lib/sentinel/scripts/ /usr/lib/sentinel/scripts/
COPY --from=builder /outfs/usr/share/sentinel/ /usr/share/sentinel/
COPY --from=builder /outfs/usr/share/doc/sentinel/ /usr/share/doc/sentinel/
RUN chown root:sentinel-capture /etc/sentinel/sentinel.toml \
    && chmod 0640 /etc/sentinel/sentinel.toml \
    && chmod 0755 /usr/bin/sentinel

USER sentinel:sentinel-capture
EXPOSE 8080
VOLUME ["/var/lib/sentinel", "/var/log/sentinel"]

HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD ["/bin/sh", "-c", "curl -sS --max-time 5 http://127.0.0.1:8080/api/v1/health | grep -q '\"version\"'"]

ENTRYPOINT ["/usr/bin/sentinel"]
CMD ["--config", "/etc/sentinel/sentinel.toml", "serve"]
