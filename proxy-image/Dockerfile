# ocproxyhop image: Go supervisor and front proxy, Python WARP egress and guard.
# Egress is WARP MASQUE only. There is no direct fallback.
ARG ALPINE_IMAGE=docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# Static Go build; the runtime image stays Alpine + Python.
FROM --platform=$BUILDPLATFORM golang:1.23-alpine AS gobuild
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" \
    go build -trimpath -ldflags="-s -w" -o /out/ocproxyhop ./cmd/ocproxyhop

FROM ${ALPINE_IMAGE}

ARG TARGETARCH
ARG USQUE_VERSION=v4.2.1
ARG USQUE_SHA256=4117e20695078af9c11edecd1a826c009bbc7ea0b7f64458612b4198910bc313

ENV PYTHONUNBUFFERED=1 \
    OC_PROXYHOP_HOME=/opt/ocproxyhop \
    OC_STATE_DIR=/var/lib/ocproxyhop \
    ROUTER_BASE=http://9router:20128 \
    PROXY_ALIAS=ocproxyhop \
    DOCKER_DISCOVERY=true \
    POOL_NAME=ocproxyhop \
    FRONT_PROXY_PORT=1080 \
    FRONT_PROXY_HOST=0.0.0.0 \
    CONTROL_PORT=18080 \
    CONTROL_HOST=127.0.0.1 \
    MASQUE_SOCKS_PORT=40000 \
    MASQUE_SHIM_PORT=18081 \
    WARP_STATE_DIR=/var/lib/ocproxyhop/warp \
    GUARD_STATE_FILE=/var/lib/ocproxyhop/guard/state.json

RUN apk add --no-cache python3 curl ca-certificates tini \
    && python3 --version

# Pinned usque release; the archive is verified before extraction.
RUN set -eu; \
    arch="${TARGETARCH:-amd64}"; \
    if [ "$arch" != "amd64" ]; then \
      echo "usque is pinned for linux_amd64 only; add a version and SHA-256 for $arch first" >&2; \
      exit 1; \
    fi; \
    curl -fsSL -o /tmp/usque.zip \
      "https://github.com/Diniboy1123/usque/releases/download/${USQUE_VERSION}/usque_${USQUE_VERSION#v}_linux_amd64.zip"; \
    echo "${USQUE_SHA256}  /tmp/usque.zip" | sha256sum -c -; \
    python3 -c "import zipfile; z=zipfile.ZipFile('/tmp/usque.zip'); z.extract('usque', '/tmp/usque-extract')"; \
    install -m 0755 /tmp/usque-extract/usque /usr/local/bin/usque; \
    rm -rf /tmp/usque.zip /tmp/usque-extract; \
    usque version

RUN adduser -D -u 10001 -s /sbin/nologin ocproxyhop \
    && mkdir -p /opt/ocproxyhop /var/lib/ocproxyhop/warp /var/lib/ocproxyhop/guard \
    && chown -R ocproxyhop:ocproxyhop /var/lib/ocproxyhop /opt/ocproxyhop

COPY --chown=ocproxyhop:ocproxyhop warp-proxy/control.py warp-proxy/egress.py \
     warp-proxy/masque_shim.py guard/guard.py /opt/ocproxyhop/
COPY warp-proxy/entrypoint.sh /usr/local/bin/
COPY --from=gobuild /out/ocproxyhop /usr/local/bin/ocproxyhop
RUN chmod 644 /opt/ocproxyhop/*.py \
    && chmod 755 /usr/local/bin/entrypoint.sh /usr/local/bin/ocproxyhop \
    && python3 -m py_compile /opt/ocproxyhop/control.py \
        /opt/ocproxyhop/egress.py /opt/ocproxyhop/masque_shim.py \
        /opt/ocproxyhop/guard.py

USER ocproxyhop
WORKDIR /opt/ocproxyhop
VOLUME ["/var/lib/ocproxyhop"]

# Front proxy, normally reached over the shared Docker network.
EXPOSE 1080

HEALTHCHECK --interval=30s --timeout=15s --start-period=240s --retries=3 \
  CMD ["/usr/local/bin/ocproxyhop", "healthcheck"]

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/ocproxyhop", "supervisor"]
