"""A2: ele geçirilmiş meşru düğüm (tehdit modeli: contracts/decisions.md).

Benign istemciyle aynı imaj, aynı PSK, aynı kod. Bloklu çizelge (iter 12) coap_common.run_a2'da:
120 s = 10 s'lik 12 blok; desen session.sh'tan. Sınıf 2, 3, 4 ve sham TEK istek döngüsüdür
(a2_single_loop): aralık, hedef boyut ve Observe kararı tek akıştan; blok yalnız isteğin
İÇERİĞİNİ seçer (aşağıdaki *_options). Sınıf 1: S bloklarında sel, B bloklarında benign döngü.
ATTACK ortam değişkeni saldırı sınıfını seçer:

  amplification : HACİMSEL. /large'a sürdürülebilir ~150/sn NON flood. Sinyal
                  hacimde (A-öznitelikleri). Her modda tespit edilir.
  fuzzing       : SEMANTİK. Benign ile AYNI hızda (U(0.5,2.0) sn) ve AYNI hedefe
                  (GET /time) giden, ama option YAPISI bozuk CoAP istekleri.
                  Anomali BOYUT/HIZA değil option yapısına girsin diye option
                  değerleri küçük tutulur (A-uzayında benign'e benzer; sinyal
                  B-özniteliklerinde). NoSec'te B ile görünür, DTLS'te payload
                  şifreli olduğu için görünmez.
  reject        : SUNUCU-REDDİ (sınıf 3). Benign hız ve istek boyutuna eşli, ama
                  bilinmeyen KRİTİK option (71) taşıyan ve sunucunun üç kipte de 4.02
                  Bad Option ile REDDETTİĞİ istekler. Sinyal yanıt kodunda/boyutunda (H5).
                  (ETag varyantı iter 9'da çıkarıldı: elective, RFC 7252 §5.4.3'e göre
                  yok sayılmalı; 4.02 kütüphaneye özgüydü.)
  observe       : yetkisiz Observe kaydı (sınıf 4), %100 Observe=0.
  sham          : SAHTE SALDIRI (negatif kontrol; H3, RQ4). S bloklarında da benign
                  içerik; etiketler ve çizelge diğer sınıflarla aynı yolla. Tespit edilebilirlik ~0,5 olmalı; değerlendirmede ayrı satır.

Sınıf 2 ve 3 istekleri de benign gibi %10 olasılıkla Observe=0 taşır (maybe_observe):
Observe'ün yokluğu yeni bir kestirme olmasın.

Her iki sınıf da AYNI aiocoap bağlamından (MODE'a göre coap:// veya coaps://)
gönderir; aynı güvenlik ilişkisi, tek DTLS oturumu.
"""
import asyncio
import os

import aiocoap
from aiocoap import GET, Message
from aiocoap.numbers.optionnumbers import OptionNumber

from coap_common import env, run_a2, seed_rng, tracked_request, uri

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
            await tracked_request(ctx, req, timeout=5)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass


def amplification_factory(ctx, clock):
    next_slot = [clock()]
    print(f"A2 ele gecirildi: /large?n={RESP} amplifikasyonu, ~{AMP_RATE}/sn, eszamanli={CONC}", flush=True)
    return [asyncio.create_task(amp_worker(ctx, clock, next_slot)) for _ in range(CONC)]


def fuzz_options(i):
    """i. varyantın option-yapı anomalileri (liste). Hepsi ELECTIVE (çift numara)
    ve sunucunun KABUL ettiği (benign gibi 2.05 döndürdüğü) anomaliler: bilinmeyen
    elective option (RFC 7252: elective bilinmeyen MUTLAKA yok sayılır) ve tekil
    option tekrarı. Böylece YANIT da benign'le aynı boyutta kalır; tek sistematik
    fark option YAPISINDA (B). Boyut telafisi time_request'te yapılır.

    NOT (iterasyon 5 bulgusu): Sunucunun REDDETTİĞİ anomaliler (ör. ETAG'ı 9 bayt
    yapmak -> 4.02 Bad Option) daha büyük bir yanıt üretir ve bu, şifreleme altında
    bile yanıt-boyutu yan-kanalından A'ya sızar. Bu yüzden 'gerçekten metadata-eşli'
    semantik saldırı, sunucunun kabul ettiği anomalilerle sınırlıdır; badlen/kritik
    reddi AYRI (A-tespit edilebilir) bir sınıftır (bkz. decisions.md)."""
    kind = i % 5
    if kind == 0:
        # Bilinmeyen ELECTIVE option (çift numara = elective), 2 baytlık opak değer
        return [OptionNumber(100).create_option(value=b"\x01\x02")]
    elif kind == 1:
        # Tekil olması gereken option'ın tekrarı (iki CONTENT_FORMAT, elective)
        return [OptionNumber.CONTENT_FORMAT.create_option(value=0),
                OptionNumber.CONTENT_FORMAT.create_option(value=0)]
    elif kind == 2:
        # Bilinmeyen elective option yığını (yüksek unknown sayısı), her biri 1 bayt
        return [OptionNumber(n).create_option(value=b"\x01") for n in (100, 102, 104, 106)]
    elif kind == 3:
        # Birkaç bilinmeyen elective option (yapı anomalisi, her biri 1 bayt)
        return [OptionNumber(n).create_option(value=b"\x01") for n in (70, 72, 74)]
    else:
        # Bilinmeyen elective + tekrar karışımı
        return [OptionNumber(100).create_option(value=b"\x01"),
                OptionNumber.CONTENT_FORMAT.create_option(value=0),
                OptionNumber.CONTENT_FORMAT.create_option(value=0)]


def fuzzing_s(i, obs):
    """S bloğu içeriği: i. fuzz varyantı + (tek akıştan çekilmiş) meşru Observe kararı."""
    return fuzz_options(i) + obs


# --- Sunucu-reddi (sınıf 3) ----------------------------------------------------
# Bilinmeyen kritik option numarası: tek (kritik), hiçbir kayıtlı option ile
# çakışmayan, Uri-Query'den (15) küçük olmayan ki delta kodlaması basit kalsın.
REJECT_CRIT_OPT = 71


def reject_options(i):
    """Reddedilen istek: bilinmeyen kritik option 71 (her istekte aynı)."""
    return [OptionNumber(REJECT_CRIT_OPT).create_option(value=b"\x01")]


def reject_s(i, obs):
    """S bloğu içeriği: bilinmeyen kritik option 71 + meşru Observe kararı."""
    return reject_options(i) + obs


# --- Yetkisiz Observe kaydı (dış-katman sinyali) -------------------------------
# Ele geçirilmiş düğüm /time'a HER istekte Observe=0 (kayıt) gönderir; benign ve
# sınıf 2/3 yalnız %10. Hız benign ile aynı (U(0.5,2.0)), boyut time_request ile eşli
# (Observe option'ın baytları telafi edilir). Tek yapısal fark Observe option'ının
# VARLIĞI. OSCORE Observe'ü DIŞ katmanda açık bırakır (ve dış kodu FETCH yapar),
# DTLS hepsini gizler -> sinyal NoSec+OSCORE'da görünür, DTLS'te gizli olmalı.
def observe_s(i, obs):
    """S bloğu içeriği: her istekte Observe=0. Observe kararı yine çekilir (çekim sayısı
    blok türüne bağlı olmasın), S'de kullanılmaz."""
    return [OptionNumber.OBSERVE.create_option(value=0)]


def sham_s(i, obs):
    """S bloğu içeriği: benign içerik (negatif kontrol)."""
    return obs


S_OPTIONS = {"fuzzing": fuzzing_s, "reject": reject_s, "observe": observe_s, "sham": sham_s}


async def main():
    seed_rng("a2")
    if ATTACK == "amplification":
        await run_a2(ATTACK, flood_factory=amplification_factory)
    else:
        await run_a2(ATTACK, s_options=S_OPTIONS[ATTACK])


if __name__ == "__main__":
    asyncio.run(main())
