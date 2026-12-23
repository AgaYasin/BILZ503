# IoT düğümü imajı: benign istemci VE A2 (ele geçirilmiş düğüm) aynı imajı kullanır.
# Bağlam testbed/ köküdür (compose: context: ., dockerfile: client/Dockerfile).
FROM python:3.12-slim
# DTLSSocket wheel yok: tinydtls kaynaktan derleniyor (autotools gerekli)
RUN apt-get update && apt-get install -y --no-install-recommends gcc make autoconf automake libtool pkg-config libc6-dev && rm -rf /var/lib/apt/lists/*
# tinydtls: DTLS. aiocoap OSCORE transport'u yalnız TÜM oscore modülleri varsa
# yüklenir (oscore_missing_modules): cbor2, cryptography, filelock, ge25519,
# lakers-python. Eksikse istemci sessizce DÜZ METİN gönderir (OSCORE uygulanmaz).
RUN pip install --no-cache-dir "aiocoap[tinydtls]==0.4.17" cbor2 "cryptography>=2.5" filelock ge25519 lakers-python
WORKDIR /app
COPY common/coap_common.py client/benign_client.py client/dtls_probe_client.py client/oscore_probe_client.py attacker/attacker_a2.py ./
CMD ["python", "-u", "benign_client.py"]
