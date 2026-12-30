# syntax=docker/dockerfile:1
# KWAF 通用 Linux 容器镜像（非宝塔 / 任意 Docker 主机 / Compose 反代部署）
# 构建：docker build -t kwaf:26.4.0 .

FROM golang:1.23.10-bookworm AS builder
WORKDIR /src/kwafd
COPY kwafd/go.mod kwafd/go.sum ./
RUN go mod download
COPY kwafd/ ./
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /out/kwafd .

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl python3 socat tzdata \
    && rm -rf /var/lib/apt/lists/*

# 内置 OWASP CRS 4.18.0（只读基础规则，放在 /opt 避免被 /data 卷覆盖）
RUN mkdir -p /opt/kwaf/crs \
    && curl -fsSL --retry 3 https://github.com/coreruleset/coreruleset/archive/refs/tags/v4.18.0.tar.gz \
       | tar -xz --strip-components=1 -C /opt/kwaf/crs \
    && cp /opt/kwaf/crs/crs-setup.conf.example /opt/kwaf/crs/crs-setup.conf \
    && chmod -R a+rX /opt/kwaf/crs

COPY --from=builder /out/kwafd /opt/kwaf/kwafd
COPY plugin/kwaf/rules/community/ /opt/kwaf/community-rules/
COPY docker/entrypoint.py /opt/kwaf/entrypoint.py
RUN chmod 0755 /opt/kwaf/kwafd /opt/kwaf/entrypoint.py

# 通过 KWAF_HOME 让核心所有可写目录（配置/数据/日志/自定义规则）集中到 /data 数据卷
ENV KWAF_HOME=/data \
    KWAF_CRS_DIR=/opt/kwaf/crs \
    KWAF_VHOST_DIR=/data/vhost \
    KWAF_SOCKET=/run/kwaf/kwafd.sock \
    UPSTREAM_HTTP=http://host.docker.internal:8080 \
    SITE_DOMAINS=localhost \
    MODE=observe \
    ADMIN_TCP_ENABLE=1 \
    TZ=Asia/Shanghai

EXPOSE 80 443 19190 19443

ENTRYPOINT ["python3", "/opt/kwaf/entrypoint.py"]
