FROM python:3.12-slim
# DTLSSocket wheel yok: tinydtls kaynaktan derleniyor (autotools gerekli)
RUN apt-get update && apt-get install -y --no-install-recommends gcc make autoconf automake libtool pkg-config libc6-dev && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "aiocoap[tinydtls]==0.4.17"
WORKDIR /app
COPY coap_server.py dtls_probe.py ./
CMD ["python", "-u", "coap_server.py"]
