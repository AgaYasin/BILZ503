"""DTLS spike sunucusu: aiocoap + tinydtls ile PSK'lı CoAPS.

aiocoap 0.4.17 kaynağından doğrulanan iki tuzak:
  1. 'tinydtls_server' transport'u varsayılan listede yalnızca
     AIOCOAP_DTLSSERVER_ENABLED ortam değişkeni varsa açılır. Açılmazsa
     sunucu hata vermez, sadece DTLS dinlemez. Bu yüzden transport'u
     açıkça veriyoruz (düz CoAP da dinlenmesin diye yalnızca o).
  2. bind portu "temel CoAP portu" olarak yorumlanır: DTLS portu
     bind[1] + (5684 - 5683) olur. bind=(..., 5684) -> DTLS 5685'e gider.
     None verince varsayılan COAPS portu 5684 kullanılır.
  3. DTLS sunucusu any-address'e (0.0.0.0 / ::) bağlanamaz
     ("The transport can not be bound to any-address"). Konteynerin
     kendi IP'sine bağlanıyoruz (BIND_ADDR, compose'ta verilir).
"""
import asyncio
import os
import socket
import sys
import aiocoap
import aiocoap.resource as resource
from aiocoap.credentials import CredentialsMap

CLIENT_ID = b"client1"
BIND_ADDR = os.environ.get("BIND_ADDR") or socket.gethostbyname(socket.gethostname())


def load_psk():
    """PSK repoda değil: Docker secret olarak /run/secrets/dtls_psk'ye bağlanır.
    Oluşturmak için README'deki 'DTLS PSK' adımına bakın."""
    path = os.environ.get("PSK_FILE", "/run/secrets/dtls_psk")
    try:
        with open(path, "rb") as f:
            text = f.read().decode("ascii").strip()
    except FileNotFoundError:
        sys.exit(f"PSK dosyasi yok: {path} (README: DTLS PSK adimi)")
    # Dosyada onaltılık metin var; anahtar onun çözülmüş hali.
    # tinydtls en fazla 16 baytlık PSK kabul ediyor (DTLS_PSK_MAX_KEY_LEN),
    # daha uzunu sessizce el sıkışmayı düşürüyor.
    try:
        psk = bytes.fromhex(text)
    except ValueError:
        sys.exit(f"PSK onaltilik (hex) degil: {path}")
    if len(psk) != 16:
        sys.exit(f"PSK 16 bayt (32 hex karakter) olmali, {len(psk)} bayt: {path}")
    return psk


class TimeResource(resource.Resource):
    async def render_get(self, request):
        return aiocoap.Message(payload=b"dtls-ok")


async def main():
    root = resource.Site()
    root.add_resource(["time"], TimeResource())

    # Sunucu tarafı anahtarlar ':' ile başlar (URI kalıbı değil, etiket).
    creds = CredentialsMap()
    creds.load_from_dict(
        {":client1": {"dtls": {"psk": load_psk(), "client-identity": CLIENT_ID}}}
    )

    await aiocoap.Context.create_server_context(
        root,
        bind=(BIND_ADDR, None),
        transports=["tinydtls_server"],
        server_credentials=creds,
    )
    print(f"DTLS sunucu {BIND_ADDR}:5684/udp uzerinde hazir (PSK)", flush=True)
    await asyncio.get_running_loop().create_future()


if __name__ == "__main__":
    asyncio.run(main())
