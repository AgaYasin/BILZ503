"""IoT düğümü ortak kodu: benign istemci ve A2 (ele geçirilmiş düğüm) aynı
kodu kullanır, böylece A2'nin benign fazı tanım gereği benign desenle aynıdır.

Bütün oturum değerleri session.sh'ın türettiği ortam değişkenlerinden gelir.
"""
import asyncio
import json
import os
import pathlib
import random
import sys
import time

from aiocoap import GET, Context, Message

DEFAULT_PORTS = {"coap": 5683, "coaps": 5684}
PSK_IDENTITY = b"client1"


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


async def make_context():
    ctx = await Context.create_client_context()
    if MODE == "dtls":
        ctx.client_credentials.load_from_dict(
            {f"coaps://{SERVER}/*": {"dtls": {"psk": load_psk(), "client-identity": PSK_IDENTITY}}}
        )
    return ctx


def my_mac():
    for n in ("eth0", "eth1"):
        p = pathlib.Path(f"/sys/class/net/{n}/address")
        if p.exists():
            return p.read_text().strip()
    return "unknown"


async def benign_loop(ctx, until=None, tag=""):
    """Benign desen: periyodik GET /time, U(0.5, 2.0) sn aralık.
    until verilirse o ana kadar (epoch sn) çalışır, yoksa sonsuza kadar."""
    while until is None or time.time() < until:
        try:
            req = Message(code=GET, uri=uri("/time"))
            resp = await asyncio.wait_for(ctx.request(req).response, timeout=10)
            print(f"{tag}GET /time -> {resp.code}", flush=True)
        except Exception as e:  # ağ hatası oturumu düşürmesin
            print(f"{tag}istek hatasi: {type(e).__name__}: {e}", flush=True)
        delay = random.uniform(0.5, 2.0)
        if until is not None:
            delay = min(delay, max(0.0, until - time.time()))
        await asyncio.sleep(delay)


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
