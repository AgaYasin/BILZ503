import asyncio
import os
import random
from aiocoap import Context, Message, GET

SERVER = os.environ.get("COAP_SERVER", "coap-server")


async def main():
    protocol = await Context.create_client_context()
    await asyncio.sleep(2)  # sunucu ayağa kalksın
    print(f"Benign istemci basladi, hedef: {SERVER}", flush=True)
    while True:
        try:
            req = Message(code=GET, uri=f"coap://{SERVER}/time")
            resp = await protocol.request(req).response
            print(f"GET /time -> {resp.code}", flush=True)
        except Exception as e:
            print(f"istek hatasi: {e}", flush=True)
        await asyncio.sleep(random.uniform(0.5, 2.0))  # gerçekçi düzensiz aralık


if __name__ == "__main__":
    asyncio.run(main())