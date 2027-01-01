FROM alpine:3.21

WORKDIR /app

# Docker buildx 会在构建时自动填充这些变量
ARG TARGETOS
ARG TARGETARCH

COPY Lite-agent-${TARGETOS}-${TARGETARCH} /app/Lite-agent

RUN chmod +x /app/Lite-agent

# Marker file so the agent skips binary self-update inside containers.
RUN touch /.lite-agent-container

ENTRYPOINT ["/app/Lite-agent"]
# 运行时请指定参数
# Please specify parameters at runtime.
# eg: docker run lite-agent -e example.com -t token --enable-remote-control=false
CMD ["--help"]
