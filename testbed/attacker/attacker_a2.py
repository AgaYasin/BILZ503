"""A2: ele geçirilmiş meşru düğüm (tehdit modeli: contracts/decisions.md).

Benign istemciyle aynı imaj, aynı PSK, aynı kod. İki-faz iskeleti (benign ->
saldırı) coap_common.run_a2'da; benign faz iki saldırı sınıfında da birebir aynı.
ATTACK ortam değişkeni saldırı sınıfını seçer:

  amplification : HACİMSEL. /large'a sürdürülebilir ~150/sn NON flood. Sinyal
                  hacimde (A-öznitelikleri). Her modda tespit edilir.
  fuzzing       : SEMANTİK. Benign ile AYNI hızda (U(0.5,2.0) sn) ve AYNI hedefe
                  (GET /time) giden, ama option YAPISI bozuk CoAP istekleri.
                  Anomali BOYUT/HIZA değil option yapısına girsin diye option
                  değerleri küçük tutulur (A-uzayında benign'e benzer; sinyal
                  B-özniteliklerinde). NoSec'te B ile görünür, DTLS'te payload
                  şifreli olduğu için görünmez.

Her iki sınıf da AYNI aiocoap bağlamından (MODE'a göre coap:// veya coaps://)
gönderir; aynı güvenlik ilişkisi, tek DTLS oturumu.
"""
import asyncio
import os

import aiocoap
from aiocoap import GET, Message
from aiocoap.numbers.optionnumbers import OptionNumber

from coap_common import env, run_a2, uri

ATTACK = env("ATTACK")

# --- Amplifikasyon (hacimsel) --------------------------------------------------
RESP = int(os.environ.get("RESP_BYTES", "1024"))
CONC = int(os.environ.get("CONCURRENCY", "8"))
# Sürdürülebilir flood hızı. aiocoap bir flood üreteci değil: 16-bit MID uzayı
# EXCHANGE_LIFETIME (247 sn) boyunca tutulduğundan ~265/sn üstü sürekli hız onu
# tüketip istemciyi ~30 sn sonra sessizce durduruyor. 150/sn bunun altında ve
# benign'in (~1/sn) 150 katı; amplifikasyon oranı (yanıt/istek ~14.5x) hızdan
# bağımsız olduğu için bu hâlâ gerçek bir amplifikasyon flood'u.
AMP_RATE = int(os.environ.get("ATTACK_RATE_PER_S", "150"))


async def amp_worker(ctx, clock, next_slot):
    interval = 1.0 / AMP_RATE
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


def amplification_factory(ctx, clock):
    next_slot = [clock()]
    print(f"A2 ele gecirildi: /large?n={RESP} amplifikasyonu, ~{AMP_RATE}/sn, eszamanli={CONC}", flush=True)
    return [asyncio.create_task(amp_worker(ctx, clock, next_slot)) for _ in range(CONC)]


def make_fuzz(i):
    """i. varyant: GET /time üzerine KÜÇÜK (boyut-nötr) bir option-yapı anomalisi.
    Sinyal hacimde/boyutta değil option yapısında olsun; tüm değerler birkaç bayt.
    aiocoap bayt düzeyinde bozuk paket gönderemediğinden kütüphanenin ifade
    edebildiği anomalilerde kalıyoruz (bkz. decisions.md). Hepsi Opaque/String
    tipli option; Uint option'a bayt değer verilmez (encode int()'e çevirir)."""
    m = Message(code=GET, uri=uri("/time"))
    kind = i % 5
    if kind == 0:
        # Bilinmeyen KRİTİK option (tek numara = kritik), 2 baytlık opak değer
        m.opt.add_option(OptionNumber(99).create_option(value=b"\x01\x02"))
    elif kind == 1:
        # Tekil olması gereken option'ın tekrarı (iki URI_HOST, kısa değer)
        m.opt.add_option(OptionNumber.URI_HOST.create_option(value="a"))
        m.opt.add_option(OptionNumber.URI_HOST.create_option(value="b"))
    elif kind == 2:
        # Tanımına aykırı uzunlukta ama KÜÇÜK: ETAG (opak, 1-8 bayt) 9 bayt -> badlen
        m.opt.add_option(OptionNumber.ETAG.create_option(value=b"\x01" * 9))
    elif kind == 3:
        # Birkaç bilinmeyen kritik option (yapı anomalisi, her biri 1 bayt)
        for num in (71, 73, 77):
            m.opt.add_option(OptionNumber(num).create_option(value=b"\x01"))
    else:
        # Çelişkili/olağandışı kombinasyon: IF_MATCH + IF_NONE_MATCH birlikte
        m.opt.add_option(OptionNumber.IF_MATCH.create_option(value=b"\x11"))
        m.opt.add_option(OptionNumber.IF_NONE_MATCH.create_option(value=b"\x01"))
    return m


async def fuzz_loop(ctx, clock):
    # Benign ile AYNI zamanlama dağılımı (U(0.5,2.0) sn): A-uzayında benign'e
    # benzesin, ayrım yalnızca option yapısında (B) kalsın.
    import random
    i = 0
    while True:
        try:
            # CON (varsayılan): parser sonucu (ör. 4.02 Bad Option) gözlemlenir.
            # Benign hızında olduğu için NSTART tıkanıklığı sorun değil.
            await asyncio.wait_for(ctx.request(make_fuzz(i)).response, timeout=5)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass  # sunucunun reddi (4.02) veya zaman aşımı beklenen; saldırı sürer
        i += 1
        await asyncio.sleep(random.uniform(0.5, 2.0))


def fuzzing_factory(ctx, clock):
    print("A2 ele gecirildi: CoAP option fuzzing (semantik, benign hizinda, flood degil)", flush=True)
    return [asyncio.create_task(fuzz_loop(ctx, clock))]


FACTORIES = {"amplification": amplification_factory, "fuzzing": fuzzing_factory}


async def main():
    await run_a2(FACTORIES[ATTACK], ATTACK)


if __name__ == "__main__":
    asyncio.run(main())
