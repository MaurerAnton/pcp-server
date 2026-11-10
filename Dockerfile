FROM alpine:edge AS builder

RUN apk add --no-cache \
    cmake ninja g++ boost-dev openssl-dev sqlite-dev \
    nlohmann-json samurai

COPY . /src
WORKDIR /src

RUN cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DPCP_BUILD_TESTS=OFF && \
    cmake --build build -j$(nproc) && \
    strip build/src/pcp-server

FROM alpine:edge

RUN apk add --no-cache \
    boost-url boost-json libstdc++ sqlite-libs openssl && \
    addgroup -S pcp && adduser -S pcp -G pcp

COPY --from=builder /src/build/src/pcp-server /usr/local/bin/
COPY --from=builder /src/src/pcp/storage/schema /usr/share/pcp-server/storage/schema

EXPOSE 8008 8448

USER pcp
ENTRYPOINT ["/usr/local/bin/pcp-server"]
CMD ["-c", "/etc/pcp/homeserver.yaml"]

# Copy Grafana dashboard
COPY contrib/grafana/pcp-dashboard.json /etc/grafana/dashboards/
