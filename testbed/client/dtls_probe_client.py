"""DTLS spike istemcisi: birkaç CoAPS GET atar, sonucu basar ve çıkar.

Çıkış kodu 0 = tüm istekler 2.05 Content ile döndü.
"""
import asyncio
import os
import sys
from aiocoap import Context, Message, GET, CONTENT

SERVER = os.environ.get("COAP_SERVER", "coap-server")
REQUESTS = int(os.environ.get("REQUESTS", "5"))
CLIENT_ID = b"client1"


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


async def main():
    ctx = await Context.create_client_context()
    ctx.client_credentials.load_from_dict(
        {f"coaps://{SERVER}/*": {"dtls": {"psk": load_psk(), "client-identity": CLIENT_ID}}}
    )
    await asyncio.sleep(4)  # sunucu + tcpdump ayağa kalksın

    ok = 0
    for i in range(REQUESTS):
        try:
            req = Message(code=GET, uri=f"coaps://{SERVER}/time")
            resp = await asyncio.wait_for(ctx.request(req).response, timeout=10)
            print(f"[{i}] {resp.code} {resp.payload!r}", flush=True)
            ok += resp.code == CONTENT
        except Exception as e:
            print(f"[{i}] HATA: {type(e).__name__}: {e}", flush=True)
        await asyncio.sleep(1)

    print(f"SONUC: {ok}/{REQUESTS} basarili", flush=True)
    await ctx.shutdown()
    sys.exit(0 if ok == REQUESTS else 1)


if __name__ == "__main__":
    asyncio.run(main())
