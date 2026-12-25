# IoT düğümü imajı: benign istemci VE A2 (ele geçirilmiş düğüm) aynı imajı kullanır.
# Bağlam testbed/ köküdür (compose: context: ., dockerfile: client/Dockerfile).
# İki yığın (iter 12.3): aiocoap 0.4.17 (varsayılan) ve libcoap 4.3.5b istemcisi (STACK=libcoap).

# --- libcoap istemcisi: spike 11a'daki yapılandırma (bookworm, OpenSSL 3.0) ---
# OpenSSL statik bağlanır: düğüm tabanının (trixie) OpenSSL 3.5'i ile DTLS el sıkışması
# TLS_PSK_WITH_AES_128_CCM_8 ile kurulamadı (SSL_connect hatası, iter 12.3 duman testi).
FROM debian:bookworm-slim AS libcoap-build
ARG LIBCOAP_TAG=v4.3.5b
ARG LIBCOAP_COMMIT=851533c3cf63d16984d370ce39d586ecb3694971
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates git build-essential cmake pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch ${LIBCOAP_TAG} https://github.com/obgm/libcoap.git /src/libcoap \
    && cd /src/libcoap && test "$(git rev-parse HEAD)" = "${LIBCOAP_COMMIT}" \
    && printf 'tag=%s\ncommit=%s\n' "${LIBCOAP_TAG}" "$(git rev-parse HEAD)" > /libcoap.version
RUN cmake -S /src/libcoap -B /src/build \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/libcoap \
        -DENABLE_DTLS=ON -DDTLS_BACKEND=openssl -DENABLE_OSCORE=ON \
        -DENABLE_DOCS=OFF -DENABLE_EXAMPLES=OFF -DENABLE_TESTS=OFF -DBUILD_SHARED_LIBS=OFF \
    && cmake --build /src/build -j"$(nproc)" && cmake --install /src/build
COPY client/libcoap_client.c /src/libcoap_client.c
RUN gcc -O2 -Wall -o /libcoap-client /src/libcoap_client.c \
        -I/opt/libcoap/include $(find /opt/libcoap -name 'libcoap-3*.a' | head -1) \
        -Wl,-Bstatic -lssl -lcrypto -Wl,-Bdynamic -ldl -lpthread \
    && ! ldd /libcoap-client | grep -E 'libssl|libcrypto' \
    && printf 'openssl=%s\n' "$(dpkg-query -W -f='${Version}' libssl-dev)" >> /libcoap.version

FROM python:3.12-slim
# DTLSSocket wheel yok: tinydtls kaynaktan derleniyor (autotools gerekli)
RUN apt-get update && apt-get install -y --no-install-recommends gcc make autoconf automake libtool pkg-config libc6-dev && rm -rf /var/lib/apt/lists/*
# tinydtls: DTLS. aiocoap OSCORE transport'u yalnız TÜM oscore modülleri varsa
# yüklenir (oscore_missing_modules): cbor2, cryptography, filelock, ge25519,
# lakers-python. Eksikse istemci sessizce DÜZ METİN gönderir (OSCORE uygulanmaz).
RUN pip install --no-cache-dir "aiocoap[tinydtls]==0.4.17" cbor2 "cryptography>=2.5" filelock ge25519 lakers-python
WORKDIR /app
COPY --from=libcoap-build /libcoap-client /app/libcoap-client
COPY --from=libcoap-build /libcoap.version /app/libcoap.version
COPY common/coap_common.py client/benign_client.py client/dtls_probe_client.py client/oscore_probe_client.py client/libcoap_node.py attacker/attacker_a2.py ./
CMD ["python", "-u", "benign_client.py"]
