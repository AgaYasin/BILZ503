"""IoT düğümü ortak kodu: benign istemci ve A2 (ele geçirilmiş düğüm) aynı
kodu kullanır, böylece A2'nin benign fazı tanım gereği benign desenle aynıdır.

Bütün oturum değerleri session.sh'ın türettiği ortam değişkenlerinden gelir.
"""
import asyncio
import collections
import hashlib
import json
import os
import pathlib
import random
import sys
import time

from aiocoap import GET, Context, Message
from aiocoap.numbers.optionnumbers import OptionNumber

DEFAULT_PORTS = {"coap": 5683, "coaps": 5684}
PSK_IDENTITY = b"client1"

# Benign istek boyutu varyansı: HEDEF option-kodlama uzunluğu (len(opt.encode()))
# bu aralıktan çekilir. Alt sınır, en büyük fuzz varyantının taban option boyutu
# (~27) + Uri-Query TLV (2) + uzatılmış-uzunluk eşiği (13) üstünde olmalı ki pad
# değeri HER varyantta ≥13 kalsın (doğrusal rejim; bkz. time_request).
SIZE_MIN, SIZE_MAX = 50, 110

# Uygulama rastgeleliği (istek boyutu, Observe kararı, aralıklar, fuzz) AYRI bir üreteçten
# gelir ve rol başına tohumlanır (makale 3.8; session.sh CLIENT_SEED_*). Global `random`
# KULLANILMAZ: aiocoap'ın token/MID üretimine dokunulmaz ve onun çekimleri dizimizi kaydırmaz.
RNG = random.Random()


def seed_rng(role):
    """role = benign | a2. Tohum session.sh'ta SHA-256("ATTACK|PROFILE|REP|rol")'den türer;
    MODE içermez -> aynı REP'te istek dizisi üç kipte aynı."""
    seed_hex = env(f"CLIENT_SEED_{role.upper()}")
    RNG.seed(int(seed_hex, 16))
    print(f"istemci tohumu ({role}): {seed_hex}", flush=True)
    return seed_hex


# Meşru Observe oranı (charter benign profil [D], sonuç görülmeden sabit): benign
# isteklerin ve sınıf 2/3 saldırı isteklerinin bu oranı Observe=0 taşır. Böylece
# Observe'ün VARLIĞI da YOKLUĞU da etiketi ele vermez (sınıf 4 hariç: %100).
OBSERVE_P = 0.10


# Saldırı döngüsü sayaçları (iter 9, tanı): gönderilen / yanıtlanan / hata alan istek
# ve hata türü. Trafiği DEĞİŞTİRMEZ; yalnız sayar. run_a2 oturum sonunda tek satır basar.
ATTACK_STATS = {"sent": 0, "responded": 0, "errors": collections.Counter(),
                "codes": collections.Counter()}


async def tracked_request(ctx, req, timeout):
    """ctx.request(req).response'u bekler ve sonucu sayar. Hata yutulur (döngüler
    eskiden de yutuyordu); iptal yukarı iletilir."""
    ATTACK_STATS["sent"] += 1
    try:
        resp = await asyncio.wait_for(ctx.request(req).response, timeout=timeout)
    except asyncio.CancelledError:
        raise
    except Exception as e:
        ATTACK_STATS["errors"][type(e).__name__] += 1
        return None
    ATTACK_STATS["responded"] += 1
    ATTACK_STATS["codes"][str(resp.code)] += 1
    return resp


def maybe_observe():
    """OBSERVE_P olasılıkla [Observe=0], aksi halde []. time_request'e extra olarak
    verilir; boyut telafisi option'ı hesaba katar, istek boyutu dağılımı değişmez."""
    if RNG.random() < OBSERVE_P:
        return [OptionNumber.OBSERVE.create_option(value=0)]
    return []


def env(name):
    value = os.environ.get(name)
    if value is None:
        sys.exit(f"{name} yok: konteyner common/session.sh ile baslatilmali")
    return value


SERVER = os.environ.get("COAP_SERVER", "coap-server")
MODE = env("MODE")
SCHEME = env("COAP_SCHEME")
SERVER_PORT = int(env("SERVER_PORT"))
# URI'de port yazmıyoruz (aiocoap kimlik bilgisi kalıbı portsuz eşleşiyor);
# bu yüzden şemanın varsayılan portu sözleşmedeki portla aynı olmalı.
assert DEFAULT_PORTS[SCHEME] == SERVER_PORT, (SCHEME, SERVER_PORT)


def uri(path):
    return f"{SCHEME}://{SERVER}{path}"


def _build_time(extra_options, qval):
    m = Message(code=GET, uri=uri("/time"))
    for o in extra_options:
        m.opt.add_option(o)
    if qval > 0:
        m.opt.add_option(OptionNumber.URI_QUERY.create_option(value="x" * qval))
    return m


def time_request(extra_options=(), target=None):
    """GET /time; benign istemci ve A2 fuzz'ı ORTAK kullanır. İstek, tek bir
    Uri-Query dolgusuyla TAM hedef option-kodlama uzunluğuna (U(SIZE_MIN,SIZE_MAX))
    getirilir. Pad DOĞRUSALDIR: Uri-Query değeri HER ZAMAN uzatılmış-uzunluk
    rejiminde (≥13 bayt) tutulur, böylece +1 değer baytı = +1 kodlama baytı; 12→13
    sınır sıçraması YOK. Hedef anomaliden BAĞIMSIZ -> benign ve fuzz'ın final boyut
    dağılımı AYNI (ortalama VE varyans). Tek sistematik fark option yapısında (B).
    Anomaliler elective olduğundan sunucu benign gibi 2.05 döndürür -> yanıt da eşli.
    Uri-Query başlığı 1 bayt (delta ≤15 küçük) + 1 ext-uzunluk baytı = 2 sabit.
    target verilirse (yalnız ısınma) RNG'den çekim YAPILMAZ."""
    if target is None:
        target = RNG.randint(SIZE_MIN, SIZE_MAX)
    base = len(_build_time(extra_options, 0).opt.encode())
    vlen = target - base - 2                       # 2 = Uri-Query TLV (başlık + ext-uzunluk)
    assert vlen >= 13, (target, base, vlen)        # doğrusal rejim garantisi (SIZE_MIN yeterli)
    m = _build_time(extra_options, vlen)
    cur = len(m.opt.encode())
    if cur != target:                              # beklenmedik TLV etkisi: tek doğrusal düzeltme
        vlen += target - cur
        m = _build_time(extra_options, vlen)
    return m


# --- Saldırı istek içerikleri: A2 (S blokları) ve ısınma (iki düğüm) ORTAK kullanır ---------
# Sınıf 2 varyantları (iter 12.3): tekrar içeren 1 ve 4 çıkarıldı. Gerekçe skor değil, libcoap
# kısıtı: OSCORE'da tekrarlanan Content-Format gönderilemiyor (spike 11a; N1, H1a, H3). Kalan üç
# varyant sırayla döner: i. S isteği -> FUZZ_KINDS[i % 3].
FUZZ_KINDS = (0, 2, 3)


def fuzz_options(i):
    """i. S isteğinin option-yapı anomalileri. Hepsi ELECTIVE (çift numara) bilinmeyen option'lar;
    sunucu benign gibi 2.05 döndürür (RFC 7252: elective bilinmeyen yok sayılır), yanıt da eşli.
    Boyut telafisi time_request'te. (Sunucunun REDDETTİĞİ anomaliler ayrı sınıf: reject.)"""
    kind = FUZZ_KINDS[i % len(FUZZ_KINDS)]
    if kind == 0:
        # Bilinmeyen ELECTIVE option (çift numara = elective), 2 baytlık opak değer
        return [OptionNumber(100).create_option(value=b"\x01\x02")]
    elif kind == 2:
        # Bilinmeyen elective option yığını (yüksek unknown sayısı), her biri 1 bayt
        return [OptionNumber(n).create_option(value=b"\x01") for n in (100, 102, 104, 106)]
    else:
        # Birkaç bilinmeyen elective option (yapı anomalisi, her biri 1 bayt)
        return [OptionNumber(n).create_option(value=b"\x01") for n in (70, 72, 74)]


# Bilinmeyen kritik option numarası: tek (kritik), hiçbir kayıtlı option ile
# çakışmayan, Uri-Query'den (15) küçük olmayan ki delta kodlaması basit kalsın.
REJECT_CRIT_OPT = 71


def reject_options(i):
    """Reddedilen istek: bilinmeyen kritik option 71 (her istekte aynı)."""
    return [OptionNumber(REJECT_CRIT_OPT).create_option(value=b"\x01")]


def load_psk():
    """PSK repoda değil: Docker secret /run/secrets/dtls_psk (README 5.2.1)."""
    path = os.environ.get("PSK_FILE", "/run/secrets/dtls_psk")
    try:
        text = pathlib.Path(path).read_text("ascii").strip()
    except FileNotFoundError:
        sys.exit(f"PSK dosyasi yok: {path} (README: DTLS PSK adimi)")
    try:
        psk = bytes.fromhex(text)
    except ValueError:
        sys.exit(f"PSK onaltilik (hex) degil: {path}")
    # tinydtls en fazla 16 bayt kabul ediyor; uzununda el sıkışma sessizce düşüyor
    if len(psk) != 16:
        sys.exit(f"PSK 16 bayt (32 hex karakter) olmali, {len(psk)} bayt: {path}")
    return psk


def load_oscore_secret():
    """OSCORE master secret: Docker secret /run/secrets/oscore_master_secret (README)."""
    path = os.environ.get("OSCORE_SECRET_FILE", "/run/secrets/oscore_master_secret")
    try:
        text = pathlib.Path(path).read_text("ascii").strip()
    except FileNotFoundError:
        sys.exit(f"OSCORE secret yok: {path} (README: OSCORE secret adimi)")
    try:
        secret = bytes.fromhex(text)
    except ValueError:
        sys.exit(f"OSCORE secret onaltilik (hex) degil: {path}")
    if len(secret) != 16:
        sys.exit(f"OSCORE secret 16 bayt (32 hex) olmali, {len(secret)} bayt: {path}")
    return secret


def build_oscore_basedir():
    """aiocoap OSCORE context'i bir dizinden yükler. Secret'tan bir basedir yazar.
    Benign ve A2 AYRI sender-id kullanır (OSCORE_SENDER_ID; aynı sid replay çakışması
    yaratır); recipient-id hep sunucunun sender-id'si (0x00). Dizin yazılabilir olmalı
    (aiocoap sequence.json/lock yazar) -> /tmp."""
    sender_id = os.environ.get("OSCORE_SENDER_ID", "01")   # benign=01, A2=02 (compose)
    basedir = pathlib.Path(f"/tmp/oscore-ctx-{sender_id}")
    basedir.mkdir(parents=True, exist_ok=True)
    # Eski dizi/lock durumunu temizle ki her oturum sıfırdan başlasın.
    for f in ("sequence.json", "lock"):
        (basedir / f).unlink(missing_ok=True)
    (basedir / "secret.json").write_text(json.dumps({
        "secret_hex": load_oscore_secret().hex(),
        "sender-id_hex": sender_id,
        "recipient-id_hex": "00",
        "algorithm": "AES-CCM-16-64-128",
        "kdf-hashfun": "sha256",
    }))
    return str(basedir)


async def make_context():
    ctx = await Context.create_client_context()
    if MODE == "dtls":
        ctx.client_credentials.load_from_dict(
            {f"coaps://{SERVER}/*": {"dtls": {"psk": load_psk(), "client-identity": PSK_IDENTITY}}}
        )
    elif MODE == "oscore":
        assert_oscore_transport(ctx)
        ctx.client_credentials.load_from_dict(
            {f"coap://{SERVER}/*": {"oscore": {"basedir": build_oscore_basedir()}}}
        )
    return ctx


def assert_oscore_transport(ctx):
    """OSCORE düz-metin guard'ı (charter açık iş #3). aiocoap OSCORE transport'u
    yalnız TÜM oscore modülleri (cbor2, cryptography, filelock, ge25519, lakers)
    varsa yüklenir; yüklenmezse istemci HATA VERMEDEN düz metin gönderir ve bu
    sahte-OSCORE veri kirliliği yaratır. Burada çalışma anında kontrol edilir;
    eksikse oturum başlamadan durur. (Sunucu da oscore modunda OSCORE'suz isteği
    4.01 ile reddeder: iki taraflı guard.)"""
    from aiocoap.defaults import oscore_missing_modules
    missing = oscore_missing_modules()
    if missing:
        sys.exit(f"OSCORE GUARD: eksik modül {missing} -> istemci düz metin gönderirdi; durduruldu")
    from aiocoap.transports.oscore import TransportOSCORE
    if not any(isinstance(t, TransportOSCORE) for t in ctx.request_interfaces):
        sys.exit("OSCORE GUARD: TransportOSCORE yüklenmedi -> istemci düz metin gönderirdi; durduruldu")


def my_mac():
    for n in ("eth0", "eth1"):
        p = pathlib.Path(f"/sys/class/net/{n}/address")
        if p.exists():
            return p.read_text().strip()
    return "unknown"


async def benign_loop(ctx, until=None, tag=""):
    """Benign desen: GET /time, U(0.5, 2.0) sn aralık, boyut-çeşitli (time_request),
    isteklerin ~%10'u meşru Observe kaydı (maybe_observe). until verilirse o ana
    kadar (epoch sn) çalışır, yoksa sonsuza kadar."""
    while until is None or time.time() < until:
        try:
            req = time_request(maybe_observe())
            resp = await asyncio.wait_for(ctx.request(req).response, timeout=10)
            print(f"{tag}GET /time -> {resp.code}", flush=True)
        except Exception as e:  # ağ hatası oturumu düşürmesin
            print(f"{tag}istek hatasi: {type(e).__name__}: {e}", flush=True)
        delay = RNG.uniform(0.5, 2.0)
        if until is not None:
            delay = min(delay, max(0.0, until - time.time()))
        await asyncio.sleep(delay)


# Simetrik ısınma (iter 13.2, charter v0.12 [D]; kural 6, 7): oturum saati başlamadan her düğüm
# KENDİ bağlamıyla art arda, beklemesiz 4 x WARMUP_PER_KIND istek gönderir: normal, fuzzing (üç
# varyant sırayla), reject (option 71), Observe=0. Hepsi oturumdaki gibi Uri-Query dolgulu. Böylece
# sunucunun oturumda kullanılan her /time yolu eşit ısınmış olur (iter 11-12'de yalnız düz GET vardı).
# Plan (sıra ve boyutlar) SABİT tohumlu ayrı bir üreteçten gelir: iki düğümde, bütün sınıf, kip,
# profil, REP ve yığınlarda AYNI; uygulama RNG'sinden HİÇ çekmez, istek dizisi (F3) kaymaz.
# Aynı bağlam oturumda sürer (tek DTLS oturumu, OSCORE sayacı kaldığı yerden). Bitince /data'ya
# hazır işareti yazılır; capture iki işareti görünce start_ts'i yazar; ısınma t<0'da kalır.
WARMUP_KINDS = ("normal", "fuzzing", "reject", "observe")
WARMUP_PER_KIND = 1000


def warmup_plan():
    """[(tür, türün kaçıncı isteği, hedef option uzunluğu)]; her çağrıda aynı liste."""
    r = random.Random(int(hashlib.sha256(b"ISINMA").hexdigest()[:16], 16))
    kinds = [k for k in WARMUP_KINDS for _ in range(WARMUP_PER_KIND)]
    r.shuffle(kinds)
    seen, plan = collections.Counter(), []
    for k in kinds:
        plan.append((k, seen[k], r.randint(SIZE_MIN, SIZE_MAX)))
        seen[k] += 1
    return plan


def warmup_options(kind, i):
    if kind == "fuzzing":
        return fuzz_options(i)
    if kind == "reject":
        return reject_options(i)
    if kind == "observe":
        return [OptionNumber.OBSERVE.create_option(value=0)]
    return []


async def warmup(ctx, role):
    plan = warmup_plan()
    t0 = time.time()
    errors, codes = collections.Counter(), collections.Counter()
    for kind, i, target in plan:
        try:
            req = time_request(warmup_options(kind, i), target)
            resp = await asyncio.wait_for(ctx.request(req).response, timeout=10)
            codes[f"{kind}:{resp.code.dotted}"] += 1
        except Exception as e:  # sayılır, ısınma sürer
            errors[type(e).__name__] += 1
    print(f"ISINMA rol={role} n={len(plan)} sure={time.time() - t0:.1f}s hata={sum(errors.values())} "
          f"hata_turleri={dict(errors)} kodlar={dict(sorted(codes.items()))}", flush=True)
    marker = pathlib.Path(os.path.dirname(env("SESSION_FILE"))) / f"warm_{env('SESSION_ID')}_{role}.ok"
    tmp = marker.with_suffix(".tmp")
    tmp.write_text(f"{time.time():.3f}\n")
    tmp.replace(marker)


async def wait_for_session(timeout=60):
    """Yakalama konteynerinin yazdığı zaman çizelgesini bekle.
    Önceki koşudan kalmış eski bir dosyayı kabul etme."""
    path = pathlib.Path(env("SESSION_FILE"))
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            sess = json.loads(path.read_text())
            if sess["session_id"] == env("SESSION_ID") and sess["start_ts"] > time.time() - 60:
                return sess
        await asyncio.sleep(0.2)
    sys.exit(f"Oturum dosyasi {timeout} sn icinde gelmedi: {path}")


# --- Bloklu çizelge (iter 12; kural 6) ------------------------------------------------
# Desen YALNIZ session.sh'ta hesaplanır (BLOCK_PATTERN, 12 karakter B/S, blok BLOCK_S sn).
# A2, isteği gönderirken hangi blokta olduğuna bakar; blok yalnız isteğin İÇERİĞİNİ belirler.
REQ_TIMEOUT_S = 10   # A2 istek zaman aşımı: iki blok türünde AYNI (benign istemciyle de aynı)


def block_pattern(sess):
    pat, bs = env("BLOCK_PATTERN"), int(env("BLOCK_S"))
    assert sess["block_pattern"] == pat and int(sess["block_s"]) == bs, (sess.get("block_pattern"), pat)
    return pat, bs


def block_at(t, start, pat, bs):
    """t anındaki blok türü ('S' / 'B'); oturum dışı 'B'."""
    k = int((t - start) // bs)
    return pat[k] if 0 <= k < len(pat) else "B"


def block_runs(start, pat, bs):
    """Bitişik aynı tür bloklar birleşmiş koşular: [(tür, başlangıç_ts, bitiş_ts)]."""
    runs = []
    for k, c in enumerate(pat):
        a, b = start + k * bs, start + (k + 1) * bs
        if runs and runs[-1][0] == c:
            runs[-1] = (c, runs[-1][1], b)
        else:
            runs.append((c, a, b))
    return runs


def _attack_summary(attack_class):
    st_ = ATTACK_STATS
    print(f"A2_SALDIRI_OZET sinif={attack_class} gonderilen={st_['sent']} yanitlanan={st_['responded']} "
          f"hata={sum(st_['errors'].values())} hata_turleri={dict(st_['errors'])} "
          f"yanit_kodlari={dict(st_['codes'])} (yalniz S bloklari)", flush=True)


async def a2_single_loop(ctx, start, pat, bs, s_options, attack_class):
    """Sınıf 2, 3, 4 ve sham: TEK istek döngüsü, oturum başından sona. Her istekte üreteçten
    aynı sırada aynı sayıda çekim (Observe kararı, hedef boyut, aralık; benign_loop'la aynı
    sıra) -> çekim sayısı blok türüne bağlı değil (F3). Blok yalnız option'ları seçer:
    S'de s_options(i, obs), B'de benign içerik (obs). Sınırda başlatma, durdurma, aralık
    kırpma ya da bekleme YOK. Zaman aşımı iki blokta da REQ_TIMEOUT_S."""
    last_s_end = max(b for c, _, b in block_runs(start, pat, bs) if c == "S")
    i, summarized = 0, False
    while True:
        obs = maybe_observe()                              # çekim 1 (her istekte)
        blk = block_at(time.time(), start, pat, bs)
        if blk == "S":
            opts = s_options(i, obs)
            i += 1
        else:
            opts = obs
        try:
            req = time_request(opts)                       # çekim 2 (hedef boyut)
            if blk == "S":
                resp = await tracked_request(ctx, req, timeout=REQ_TIMEOUT_S)
            else:
                resp = await asyncio.wait_for(ctx.request(req).response, timeout=REQ_TIMEOUT_S)
            print(f"[A2 {blk}] GET /time -> {resp.code if resp else 'hata'}", flush=True)
        except asyncio.CancelledError:
            raise
        except Exception as e:                             # ağ hatası oturumu düşürmesin
            print(f"[A2 {blk}] istek hatasi: {type(e).__name__}: {e}", flush=True)
        if not summarized and time.time() >= last_s_end:
            _attack_summary(attack_class)
            summarized = True
        await asyncio.sleep(RNG.uniform(0.5, 2.0))         # çekim 3 (aralık, kırpılmaz)


async def a2_flood_schedule(ctx, start, pat, bs, flood_factory, attack_class):
    """Sınıf 1: S koşularında bugünkü sel (flood_factory'nin task'ları), B koşularında benign
    döngü (benign_loop, koşu sonuna kadar). Bitişik S blokları tek koşu."""
    clock = asyncio.get_running_loop().time
    for c, a, b in block_runs(start, pat, bs):
        await asyncio.sleep(max(0.0, a - time.time()))
        if c == "B":
            await benign_loop(ctx, until=b, tag="[A2 B] ")
        else:
            tasks = flood_factory(ctx, clock)
            await asyncio.sleep(max(0.0, b - time.time()))   # kesin durak
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
    _attack_summary(attack_class)
    await benign_loop(ctx, tag="[A2 sonra] ")             # oturum dışı; capture bitirir


def write_labels(sess, attack_class):
    """Etiket dosyası (oturum başında): S koşusu başına bir kayıt (planlanan aralık). aiocoap ve
    libcoap A2'si ORTAK kullanır."""
    pat, bs = block_pattern(sess)
    start = float(sess["start_ts"])
    mac = my_mac()
    rec = [{
        "session_id": env("SESSION_ID"), "mode": env("MODE_TAG"),
        "profile": env("PROFILE"), "repetition": env("REP"), "stack": env("STACK"),
        "threat_model": "A2", "attacker_mac": mac,
        "attack_class": attack_class, "intensity": {"amplification": "high", "sham": "none"}.get(attack_class, "low"),
        "session_start_ts": sess["start_ts"], "block_s": bs, "block_pattern": pat,
        "start_ts": a, "end_ts": b,
    } for c, a, b in block_runs(start, pat, bs) if c == "S"]
    out = pathlib.Path(env("LABELS_FILE"))
    tmp = out.with_suffix(".tmp")
    tmp.write_text(json.dumps(rec, indent=2))
    tmp.replace(out)
    print(f"A2 bloklu cizelge: mac={mac} desen={pat} ({attack_class}, {env('STACK')}); etiket yazildi: "
          f"{out.name} ({len(rec)} S araligi)", flush=True)


async def run_a2(attack_class, s_options=None, flood_factory=None):
    """A2 iskeleti (iter 12, bloklu çizelge). Etiket dosyası oturum başında, S koşusu başına
    bir kayıtla yazılır (planlanan aralık; pencere etiketi isteğin gönderildiği bloktan,
    extract_features). attack_class ATTACK ile tutarlı olmalı."""
    assert attack_class == env("ATTACK"), (attack_class, env("ATTACK"))
    assert (s_options is None) != (flood_factory is None)

    ctx = await make_context()
    await asyncio.sleep(2)  # sunucu ayağa kalksın (benign istemciyle aynı)
    await warmup(ctx, "a2")
    sess = await wait_for_session()
    pat, bs = block_pattern(sess)
    start = float(sess["start_ts"])
    write_labels(sess, attack_class)

    if flood_factory is not None:
        await a2_flood_schedule(ctx, start, pat, bs, flood_factory, attack_class)
    else:
        await a2_single_loop(ctx, start, pat, bs, s_options, attack_class)
