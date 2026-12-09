# syntax=docker/dockerfile:1
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY web ./web
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/overedlink ./cmd/overedlink
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/overedv-mail-bridge ./cmd/overedv-mail-bridge

FROM alpine:3.21
RUN apk add --no-cache sqlite \
    && addgroup -S -g 10001 overedlink && adduser -S -u 10001 -G overedlink overedlink \
    && mkdir -p /data && chown 10001:10001 /data
COPY --from=build /out/overedlink /usr/local/bin/overedlink
COPY --from=build /out/overedv-mail-bridge /usr/local/bin/overedv-mail-bridge
USER 10001:10001
WORKDIR /data
EXPOSE 36100/tcp 36100/udp 36101/tcp 50017/tcp 50018/udp 31313/tcp 3657/udp
ENTRYPOINT ["/usr/local/bin/overedlink"]
CMD ["serve", "-data-dir", "/data", "-http", "0.0.0.0:36101"]
