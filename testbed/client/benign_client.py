"""Benign IoT istemcisi: MODE=nosec ise coap://, MODE=dtls ise coaps:// + PSK."""
import asyncio

from coap_common import MODE, benign_loop, make_context, seed_rng, uri


async def main():
    seed_rng("benign")
    ctx = await make_context()
    await asyncio.sleep(2)  # sunucu ayağa kalksın
    print(f"Benign istemci basladi, mod={MODE}, hedef: {uri('/time')}", flush=True)
    await benign_loop(ctx)


if __name__ == "__main__":
    asyncio.run(main())
