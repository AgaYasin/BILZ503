"""A2: ele geçirilmiş meşru düğüm (tehdit modeli: contracts/decisions.md).

Benign istemciyle aynı imaj, aynı PSK, aynı kod. Tek güvenlik ilişkisi (tek
aiocoap bağlamı = tek soket = tek DTLS oturumu), iki faz:
  [0, ATTACK_START_OFFSET_S)                  benign desen (GET /time)
  [ATTACK_START_OFFSET_S, +ATTACK_DURATION_S) /large amplifikasyonu
Gerçek saldırı başlangıç/bitiş zamanları etiket JSON'una yazılır.
"""
import asyncio
import json
import os
import pathlib
import time

import aiocoap
from aiocoap import GET, Message

from coap_common import benign_loop, env, make_context, my_mac, uri, wait_for_session

RESP = int(os.environ.get("RESP_BYTES", "1024"))
CONC = int(os.environ.get("CONCURRENCY", "8"))
# Sürdürülebilir flood hızı. aiocoap bir flood üreteci değil: 16-bit MID uzayı
# EXCHANGE_LIFETIME (247 sn) boyunca tutulduğundan, ~265/sn üstü sürekli hız MID
# uzayını tüketip istemciyi ~30 sn sonra sessizce durduruyor. 150/sn hem bunun
# altında kalıyor hem de benign'in (~1/sn) 150 katı: amplifikasyon oranı (yanıt/
# istek ~14.5x) hızdan bağımsız olduğu için bu hâlâ gerçek bir amplifikasyon flood'u.
RATE = int(os.environ.get("ATTACK_RATE_PER_S", "150"))
OFFSET = int(env("ATTACK_START_OFFSET_S"))
DURATION = int(env("ATTACK_DURATION_S"))


async def amplification_worker(ctx, clock, next_slot):
    # transport_tuning=Unreliable => NON: gerçek amplifikasyon saldırganı ACK
    # beklemez, yansıyan baytı en çoklar. next_slot paylaşılan bir zamanlayıcı;
    # worker'lar toplam hızı RATE'te tutar. Süre dolunca main bu görevi iptal eder.
    interval = 1.0 / RATE
    while True:
        now = clock()
        slot = max(now, next_slot[0])
        next_slot[0] = slot + interval
        await asyncio.sleep(slot - now)
        try:
            req = Message(code=GET, uri=uri(f"/large?n={RESP}"),
                          transport_tuning=aiocoap.Unreliable)
            await asyncio.wait_for(ctx.request(req).response, timeout=5)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass


async def main():
    sess = await wait_for_session()
    attack_start = sess["start_ts"] + OFFSET
    attack_end = attack_start + DURATION
    ctx = await make_context()
    mac = my_mac()

    print(f"A2 benign faz: mac={mac}, {OFFSET} sn normal trafik", flush=True)
    await benign_loop(ctx, until=attack_start, tag="[A2 benign] ")
    await asyncio.sleep(max(0.0, attack_start - time.time()))

    real_start = time.time()
    print(f"A2 ele gecirildi: /large?n={RESP} amplifikasyonu, {DURATION} sn, ~{RATE}/sn, eszamanli={CONC}", flush=True)
    clock = asyncio.get_running_loop().time
    next_slot = [clock()]
    tasks = [asyncio.create_task(amplification_worker(ctx, clock, next_slot)) for _ in range(CONC)]
    await asyncio.sleep(max(0.0, attack_end - time.time()))  # kesin durak
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    real_end = time.time()

    rec = [{
        "session_id": env("SESSION_ID"), "mode": env("MODE_TAG"),
        "profile": env("PROFILE"), "repetition": env("REP"),
        "threat_model": "A2", "attacker_mac": mac,
        "attack_class": "amplification", "intensity": "high",
        "session_start_ts": sess["start_ts"],
        "start_ts": round(real_start, 3), "end_ts": round(real_end, 3),
    }]
    out = pathlib.Path(env("LABELS_FILE"))
    tmp = out.with_suffix(".tmp")
    tmp.write_text(json.dumps(rec, indent=2))
    tmp.replace(out)
    print(f"A2 saldiri bitti, etiket yazildi: {out.name}", flush=True)

    # Çıkma: oturumu yakalama konteyneri bitirir (--exit-code-from capture)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
