"""Benign IoT istemcisi: MODE=nosec ise coap://, MODE=dtls ise coaps:// + PSK.
STACK=libcoap ise aynı çizelgeyi libcoap istemcisi oynatır (libcoap_node.py)."""
import asyncio
import os

from coap_common import MODE, benign_loop, make_context, seed_rng, uri, wait_for_session, warmup


async def main():
    seed_rng("benign")
    ctx = await make_context()
    await asyncio.sleep(2)  # sunucu ayağa kalksın
    await warmup(ctx, "benign")   # iter 11.2: oturum saati ısınmadan sonra başlar
    await wait_for_session()
    print(f"Benign istemci basladi, mod={MODE}, hedef: {uri('/time')}", flush=True)
    await benign_loop(ctx)


if __name__ == "__main__":
    if os.environ.get("STACK") == "libcoap":
        import libcoap_node
        asyncio.run(libcoap_node.main("benign"))
    else:
        asyncio.run(main())
