"""OSCORE interop probe (aiocoap istemci <-> Californium sunucu).

Tekrarlanabilir kontrol: REQUESTS kadar GET /time gönderir, her biri 2.05 Content
dönmeli. OBSERVE=1 ise isteklere Observe=0 option'ı eklenir (dış-katman Observe
premisini pcap'te doğrulamak için). Çıkış kodu 0 = hepsi 2.05.

Not: Sunucu oscore modunda OSCORE'suz isteği 4.01 ile reddeder; yani 2.05 almak,
isteğin gerçekten OSCORE ile korunduğunu da gösterir (düz-metin guard'ı).
"""
import asyncio
import os
import sys

from aiocoap import CONTENT
from aiocoap.numbers.optionnumbers import OptionNumber

from coap_common import MODE, make_context, time_request

REQUESTS = int(os.environ.get("REQUESTS", "5"))
OBSERVE = os.environ.get("OBSERVE", "0") == "1"


async def main():
    if MODE != "oscore":
        sys.exit(f"oscore_probe yalnız MODE=oscore ile anlamlı (verilen: {MODE})")
    ctx = await make_context()
    await asyncio.sleep(4)  # sunucu + tcpdump ayağa kalksın
    ok = 0
    for i in range(REQUESTS):
        extra = [OptionNumber.OBSERVE.create_option(value=0)] if OBSERVE else []
        try:
            resp = await asyncio.wait_for(ctx.request(time_request(extra)).response, timeout=10)
            print(f"[{i}] {resp.code}", flush=True)
            ok += resp.code == CONTENT
        except Exception as e:
            print(f"[{i}] HATA: {type(e).__name__}: {e}", flush=True)
        await asyncio.sleep(1)
    print(f"SONUC: {ok}/{REQUESTS} basarili (OSCORE, observe={OBSERVE})", flush=True)
    sys.exit(0 if ok == REQUESTS else 1)


if __name__ == "__main__":
    asyncio.run(main())
