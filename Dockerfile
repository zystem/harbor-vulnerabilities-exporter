FROM nimlang/nim:2.2.4-alpine@sha256:47a9afd5e2d02f6a48fa13235462cb7356c4a04f7705689829f15b29d3fd8c4b AS builder

WORKDIR /src

RUN apk add --no-cache \
    gcc \
    musl-dev \
    openssl-dev \
    git

COPY harbor_vulnerabilities_exporter.nimble .
RUN nimble install -y --depsOnly

COPY src src
RUN mkdir -p /out \
    && nimble buildExporter \
    && cp build/harbor-vulnerabilities-exporter /out/harbor-vulnerabilities-exporter

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

RUN apk add --no-cache ca-certificates curl

RUN mkdir -p /data && chown 65534:65534 /data

COPY --from=builder /out/harbor-vulnerabilities-exporter /usr/local/bin/harbor-vulnerabilities-exporter
COPY LICENSE THIRD_PARTY_NOTICES /usr/share/licenses/harbor-vulnerabilities-exporter/

USER 65534:65534

EXPOSE 9090

ENTRYPOINT ["/usr/local/bin/harbor-vulnerabilities-exporter"]
