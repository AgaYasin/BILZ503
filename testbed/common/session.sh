#!/bin/sh
# Oturum sözleşmesinin (contracts/session.md) TEK uygulama noktası.
# Bütün konteynerler bu betikle başlar: sabitleri zorlar, metadata'yı doğrular,
# SESSION_ID ve dosya adlarını türetir, sonra asıl komutu exec eder.
set -eu

die() { echo "OTURUM HATASI: $*" >&2; exit 64; }

# --- Sabit parametreler: ortamdan değiştirilemez -----------------------------
C_SESSION_DURATION_S=120
C_ATTACK_DURATION_S=60
C_WINDOW_S=1.0
# Bloklu çizelge (iter 12): 120 s = 10 s'lik 12 blok = 3 dörtlü; blok deseni aşağıda
# ATTACK|PROFILE|REP'ten türetilir. ATTACK_START_OFFSET_S KALKTI.
C_BLOCK_S=10

for v in SESSION_DURATION_S ATTACK_DURATION_S WINDOW_S BLOCK_S; do
    eval "given=\${$v:-}"
    eval "fixed=\$C_$v"
    if [ -n "$given" ] && [ "$given" != "$fixed" ]; then
        die "$v=$given sozlesmeyle celisiyor (sabit: $fixed, bkz. contracts/session.md)"
    fi
    eval "$v=\$fixed"
done
# --- Oturum metadata'sı: ayrı değişkenler, tutarlılık kontrolü ---------------
ATTACK=${ATTACK:-amplification}
MODE=${MODE:-}
COOKIE=${COOKIE:-}
PROFILE=${PROFILE:-}
REP=${REP:-}
STACK=${STACK:-aiocoap}

case "$ATTACK" in
    amplification|fuzzing|reject|observe|sham) ;;
    *) die "ATTACK amplification|fuzzing|reject|observe|sham olmali (verilen: '$ATTACK')" ;;
esac
case "$MODE" in
    nosec)
        [ -z "$COOKIE" ] || die "MODE=nosec iken COOKIE bos olmali (verilen: '$COOKIE')"
        MODE_TAG=nosec; SERVER_PORT=5683; COAP_SCHEME=coap ;;
    oscore)
        # OSCORE düz CoAP/UDP üzerinde çalışır (coap://, 5683). Cookie yalnız DTLS'e ait.
        [ -z "$COOKIE" ] || die "MODE=oscore iken COOKIE bos olmali (verilen: '$COOKIE')"
        MODE_TAG=oscore; SERVER_PORT=5683; COAP_SCHEME=coap ;;
    dtls)
        case "$COOKIE" in
            on|off) ;;
            *) die "MODE=dtls iken COOKIE on|off olmali (verilen: '$COOKIE')" ;;
        esac
        MODE_TAG="dtls-cookie-$COOKIE"; SERVER_PORT=5684; COAP_SCHEME=coaps ;;
    *)  die "MODE nosec|oscore|dtls olmali (verilen: '$MODE')" ;;
esac
# PROFILE = benign /time yanıt payload'ı (contracts/session.md). Sunucu uygular;
# yanıt boyutu isteğin türüne ve gönderene BAKMAZ.
#   p1: sabit 26 B (duyarlılık koşulu)   p2: U(16;48) B rastgele ASCII (ANA profil)
#   p3: p2 + /time 2.05 ve 4.02 payload'ı 48 B'ye boşlukla dolgulanır (RQ5, H5)
case "$PROFILE" in
    p1|p2|p3) ;;
    *) die "PROFILE p1|p2|p3 olmali (verilen: '$PROFILE')" ;;
esac
# STACK (iter 12.3, çapraz yığın): benign VE A2 aynı istemci yığınını kullanır; sunucu aynı.
# libcoap yalnız fuzzing ve reject için (charter: çapraz-yığın sınıf 2, 3).
case "$STACK" in
    aiocoap) STACK_TAG="" ;;
    libcoap)
        case "$ATTACK" in fuzzing|reject) ;; *) die "STACK=libcoap yalniz fuzzing|reject (verilen: '$ATTACK')" ;; esac
        STACK_TAG="_libcoap" ;;
    *) die "STACK aiocoap|libcoap olmali (verilen: '$STACK')" ;;
esac
case "$REP" in
    r[1-9]|r[1-3][0-9]|r40) ;;              # pilot
    r9[0-9]) ;;                             # deneme, matris dışı (iter 14.4)
    r10[1-9]|r1[12][0-9]|r130) ;;           # doğrulayıcı koşu (iter 14.1); pilotla ad ve tohum ayrık
    *) die "REP r1..r40, r90..r99 ya da r101..r130 olmali (verilen: '$REP')" ;;
esac

# --- Bloklu çizelge (iter 12; kural 6): etiket oturum içi zamandan bağımsız -------
# 12 blok = 3 dörtlü; her dörtlü B-S-S-B (bit 0) ya da S-B-B-S (bit 1). Dörtlü i'nin biti
# SHA-256("ATTACK|PROFILE|REP")'in ilk baytının i. biti. MODE hash'e GİRMEZ: aynı tekrar üç
# kipte aynı çizelgeyi paylaşır (eşleştirilmiş karşılaştırma, RQ1). Toplam saldırı 6 blok
# = 60 s. Değer YALNIZ burada hesaplanır; ortamdan farklı verilirse hata.
[ -z "${ATTACK_START_OFFSET_S:-}" ] || die "ATTACK_START_OFFSET_S kalkti (iter 12, bloklu cizelge)"
_b=$((0x$(printf '%s' "$ATTACK|$PROFILE|$REP" | sha256sum | cut -c1-2)))
C_BLOCK_PATTERN=""
for _i in 0 1 2; do
    if [ $(( (_b >> _i) & 1 )) -eq 0 ]; then C_BLOCK_PATTERN="${C_BLOCK_PATTERN}BSSB"
    else C_BLOCK_PATTERN="${C_BLOCK_PATTERN}SBBS"; fi
done
if [ -n "${BLOCK_PATTERN:-}" ] && [ "$BLOCK_PATTERN" != "$C_BLOCK_PATTERN" ]; then
    die "BLOCK_PATTERN=$BLOCK_PATTERN turetilen degerle celisiyor ($C_BLOCK_PATTERN)"
fi
BLOCK_PATTERN=$C_BLOCK_PATTERN
_ns=$(printf '%s' "$BLOCK_PATTERN" | tr -cd 'S' | wc -c)
[ ${#BLOCK_PATTERN} -eq $((SESSION_DURATION_S / BLOCK_S)) ] || die "blok sayisi SESSION_DURATION_S/BLOCK_S degil"
[ $((_ns * BLOCK_S)) -eq "$ATTACK_DURATION_S" ] || die "S bloklarinin toplami ATTACK_DURATION_S degil"

# --- İstemci tohumları (makale 3.8): SHA-256("ATTACK|PROFILE|REP|rol"), 16 hex -----
# MODE girmez (aynı istek dizisi üç kipte); roller farklı tohum alır. Yalnız
# uygulamanın kendi rastgeleliği (istek boyutu, Observe kararı, aralıklar, fuzz) bu
# tohumdan gelir; token, MID ve anahtar üretimine DOKUNULMAZ.
CLIENT_SEED_BENIGN=$(printf '%s' "$ATTACK|$PROFILE|$REP|benign" | sha256sum | cut -c1-16)
CLIENT_SEED_A2=$(printf '%s' "$ATTACK|$PROFILE|$REP|a2" | sha256sum | cut -c1-16)

# --- Türetilenler: SESSION_ID ve dosya adları yalnızca burada oluşur ----------
SESSION_ID="${ATTACK}_${MODE_TAG}${STACK_TAG}_${PROFILE}_${REP}"   # yığın yalnız libcoap'ta
PCAP_FILE="/data/pcap_${SESSION_ID}.pcap"
LABELS_FILE="/data/labels_${SESSION_ID}.json"
SESSION_FILE="/data/session_${SESSION_ID}.json"
FEATURES_FILE="/data/features_${SESSION_ID}.csv"

export CLIENT_SEED_BENIGN CLIENT_SEED_A2
export SESSION_DURATION_S ATTACK_DURATION_S WINDOW_S BLOCK_S BLOCK_PATTERN \
       ATTACK MODE COOKIE PROFILE REP STACK MODE_TAG SERVER_PORT COAP_SCHEME \
       SESSION_ID PCAP_FILE LABELS_FILE SESSION_FILE FEATURES_FILE

[ $# -gt 0 ] || die "calistirilacak komut verilmedi"
exec "$@"
