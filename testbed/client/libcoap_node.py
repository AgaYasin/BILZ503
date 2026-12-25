"""libcoap yığını (iter 12.3, STACK=libcoap): benign istemci ve A2 aynı yığını kullanır.

Rastgelelik C'de YENİDEN YAZILMAZ: bu betik coap_common'un üretecini aynı tohumla (seed_rng) kurar ve
aiocoap döngüsüyle (benign_loop / a2_single_loop) AYNI sırada aynı çekimleri yapar: Observe kararı
(maybe_observe), hedef boyut (time_request'teki randint), aralık (uniform). Satırları bir çizelge
dosyasına yazar; libcoap_client onu oynatır. Blok bilgisi (BLOCK_PATTERN, BLOCK_S) ortamdan gelir; C
istemcisi bloğa gönderim anında bakar ve blok yalnız içeriği seçer.

  hedef_uzunluk = 4 (CoAP başlığı) + 2 (aiocoap token uzunluğu; iter 12 verisinde ısınma ve oturumda
                  hep 2) + hedef option kodlama uzunluğu (aiocoap, Uri-Host dahil)

A2'de etiket dosyasını bu betik yazar (coap_common.write_labels, aiocoap'la aynı).
"""
import asyncio
import os
import pathlib
import sys

from coap_common import (OBSERVE_P, RNG, SIZE_MAX, SIZE_MIN, WARMUP_KINDS, env, seed_rng, wait_for_session,
                         warmup_plan, write_labels)

AIOCOAP_HDR, AIOCOAP_TKL = 4, 2
N_ROWS = 600            # 120 s'de en çok ~240 istek (en kısa aralık 0,5 s)
CLIENT = "/app/libcoap-client"


def write_schedule(path):
    with open(path, "w") as f:
        f.write("# obs hedef_uzunluk aralik_s (coap_common RNG, aiocoap cekim sirasi)\n")
        for _ in range(N_ROWS):
            obs = int(RNG.random() < OBSERVE_P)                 # maybe_observe
            target = RNG.randint(SIZE_MIN, SIZE_MAX)            # time_request
            delay = RNG.uniform(0.5, 2.0)                       # döngü sonu bekleme
            f.write(f"{obs} {AIOCOAP_HDR + AIOCOAP_TKL + target} {delay!r}\n")


def write_warmup(path):
    """Isınma planı (coap_common.warmup_plan; aiocoap'la aynı sıra ve hedef uzunluk)."""
    with open(path, "w") as f:
        f.write("# tur(0 normal,1 fuzzing,2 reject,3 observe) sira hedef_uzunluk\n")
        for kind, i, target in warmup_plan():
            f.write(f"{WARMUP_KINDS.index(kind)} {i} {AIOCOAP_HDR + AIOCOAP_TKL + target}\n")


async def main(role):
    assert env("STACK") == "libcoap"
    if role == "a2":
        assert env("ATTACK") in ("fuzzing", "reject"), env("ATTACK")
    seed_rng(role)
    sched = f"/tmp/sched_{role}.tsv"
    write_schedule(sched)
    warm = f"/tmp/warm_{role}.tsv"
    write_warmup(warm)
    marker = pathlib.Path(os.path.dirname(env("SESSION_FILE"))) / f"warm_{env('SESSION_ID')}_{role}.ok"
    proc = await asyncio.create_subprocess_exec(
        CLIENT, env={**os.environ, "ROLE": role, "SCHED_FILE": sched, "WARM_FILE": warm, "WARM_MARKER": str(marker)})
    if role == "a2":
        wait = asyncio.ensure_future(wait_for_session(timeout=300))
        done, _ = await asyncio.wait({wait, asyncio.ensure_future(proc.wait())},
                                     return_when=asyncio.FIRST_COMPLETED)
        if wait not in done:
            sys.exit(f"libcoap istemcisi oturumdan once cikti: rc={proc.returncode}")
        write_labels(wait.result(), env("ATTACK"))
    rc = await proc.wait()
    sys.exit(f"libcoap istemcisi cikti: rc={rc}")   # normalde çıkmaz; capture bitirir


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
