# libcoap istemci fizibilite spike'ı (iterasyon 11a). Yalnız inceleme; oturum koşmaz.
# libcoap kararlı etiketten (rc değil) OpenSSL DTLS arka ucu ve OSCORE ile derlenir.
FROM debian:bookworm-slim AS build
ARG LIBCOAP_TAG=v4.3.5b
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates git build-essential cmake pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch ${LIBCOAP_TAG} https://github.com/obgm/libcoap.git /src/libcoap \
    && cd /src/libcoap \
    && printf 'tag=%s\ncommit=%s\n' "${LIBCOAP_TAG}" "$(git rev-parse HEAD)" > /libcoap.version
RUN cmake -S /src/libcoap -B /src/build \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/libcoap \
        -DENABLE_DTLS=ON -DDTLS_BACKEND=openssl -DENABLE_OSCORE=ON \
        -DENABLE_DOCS=OFF -DENABLE_EXAMPLES=OFF -DENABLE_TESTS=OFF -DBUILD_SHARED_LIBS=OFF \
    && cmake --build /src/build -j"$(nproc)" && cmake --install /src/build
COPY client.c /src/client.c
RUN gcc -O2 -Wall -o /spike-client /src/client.c \
        -I/opt/libcoap/include $(find /opt/libcoap -name 'libcoap-3*.a' | head -1) -lssl -lcrypto

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 openssl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /spike-client /usr/local/bin/spike-client
COPY --from=build /libcoap.version /libcoap.version
ENTRYPOINT ["/usr/local/bin/spike-client"]
