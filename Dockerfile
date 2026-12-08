# syntax=docker/dockerfile:1
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY web ./web
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/overedlink ./cmd/overedlink

FROM alpine:3.21
RUN apk add --no-cache sqlite \
    && addgroup -S -g 10001 overedlink && adduser -S -u 10001 -G overedlink overedlink \
    && mkdir -p /data && chown 10001:10001 /data
COPY --from=build /out/overedlink /usr/local/bin/overedlink
USER 10001:10001
WORKDIR /data
EXPOSE 36100/tcp 36100/udp 36101/tcp 50017/tcp 50018/udp
ENTRYPOINT ["/usr/local/bin/overedlink"]
CMD ["serve", "-data-dir", "/data", "-http", "0.0.0.0:36101"]
