FROM golang:1.24.8-alpine3.22 AS build
RUN apk add --no-cache git
WORKDIR /build
RUN git clone --depth 1 --branch RELEASE.2025-03-12T17-29-24Z https://github.com/minio/mc.git .
RUN CGO_ENABLED=0 go build -p 2 -trimpath -ldflags='-s -w' -o /out/mc .
FROM alpine:3.21.3
RUN apk add --no-cache ca-certificates
COPY --from=build /out/mc /usr/local/bin/mc
COPY policies /policies
COPY init.sh /init.sh
USER 10001:10001
ENTRYPOINT ["/bin/sh", "/init.sh"]
