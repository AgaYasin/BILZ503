import asyncio
import datetime
import aiocoap
import aiocoap.resource as resource


class TimeResource(resource.Resource):
    """Küçük yanıt veren kaynak: normal trafik için."""
    async def render_get(self, request):
        now = datetime.datetime.now().isoformat().encode("ascii")
        return aiocoap.Message(payload=now)


class LargeResource(resource.Resource):
    """Büyük yanıt veren kaynak: amplifikasyon hedefi.
    İstek 'n' sorgusuyla yanıt boyutunu belirler, örn. /large?n=800"""
    async def render_get(self, request):
        n = 256
        for opt in request.opt.uri_query:
            if opt.startswith("n="):
                try:
                    n = min(int(opt[2:]), 4096)
                except ValueError:
                    pass
        payload = (b"A" * n)
        return aiocoap.Message(payload=payload)


async def main():
    root = resource.Site()
    root.add_resource(["time"], TimeResource())
    root.add_resource(["large"], LargeResource())
    # 0.0.0.0: konteyner dışından erişilebilsin diye tüm arayüzleri dinle
    await aiocoap.Context.create_server_context(root, bind=("0.0.0.0", 5683))
    print("CoAP sunucusu 5683/udp portunda hazir (NoSec)", flush=True)
    await asyncio.get_running_loop().create_future()  # sonsuza kadar çalış


if __name__ == "__main__":
    asyncio.run(main())