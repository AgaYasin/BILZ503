FROM python:3.12-slim
# DTLSSocket wheel yok: tinydtls kaynaktan derleniyor (autotools gerekli)
RUN apt-get update && apt-get install -y --no-install-recommends gcc make autoconf automake libtool pkg-config libc6-dev && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "aiocoap[tinydtls]>=0.4.12"
WORKDIR /app
COPY benign_client.py dtls_probe_client.py ./
CMD ["python", "-u", "benign_client.py"]
