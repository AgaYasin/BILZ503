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
# ATTACK_START_OFFSET_S sabit DEĞİL: aşağıda ATTACK|PROFILE|REP'ten türetilir.

for v in SESSION_DURATION_S ATTACK_DURATION_S WINDOW_S; do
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
case "$REP" in
    r[1-9]|r[1-3][0-9]|r40) ;;
    *) die "REP r1..r40 olmali (verilen: '$REP')" ;;
esac

# --- Saldırı başlangıcı: 30..60 s, "ATTACK|PROFILE|REP"in SHA-256'sından ----------
# MODE hash'e GİRMEZ: aynı tekrar üç kipte aynı zaman çizelgesini paylaşır
# (eşleştirilmiş karşılaştırma, RQ1). Değer YALNIZ burada hesaplanır.
_h=$(printf '%s' "$ATTACK|$PROFILE|$REP" | sha256sum | cut -c1-8)
C_ATTACK_START_OFFSET_S=$((30 + 0x$_h % 31))
if [ -n "${ATTACK_START_OFFSET_S:-}" ] && [ "$ATTACK_START_OFFSET_S" != "$C_ATTACK_START_OFFSET_S" ]; then
    die "ATTACK_START_OFFSET_S=$ATTACK_START_OFFSET_S turetilen degerle celisiyor ($C_ATTACK_START_OFFSET_S)"
fi
ATTACK_START_OFFSET_S=$C_ATTACK_START_OFFSET_S

# --- İstemci tohumları (makale 3.8): SHA-256("ATTACK|PROFILE|REP|rol"), 16 hex -----
# MODE girmez (aynı istek dizisi üç kipte); roller farklı tohum alır. Yalnız
# uygulamanın kendi rastgeleliği (istek boyutu, Observe kararı, aralıklar, fuzz) bu
# tohumdan gelir; token, MID ve anahtar üretimine DOKUNULMAZ.
CLIENT_SEED_BENIGN=$(printf '%s' "$ATTACK|$PROFILE|$REP|benign" | sha256sum | cut -c1-16)
CLIENT_SEED_A2=$(printf '%s' "$ATTACK|$PROFILE|$REP|a2" | sha256sum | cut -c1-16)
[ $((ATTACK_START_OFFSET_S + ATTACK_DURATION_S)) -le "$SESSION_DURATION_S" ] \
    || die "ATTACK_START_OFFSET_S + ATTACK_DURATION_S > SESSION_DURATION_S"

# --- Türetilenler: SESSION_ID ve dosya adları yalnızca burada oluşur ----------
SESSION_ID="${ATTACK}_${MODE_TAG}_${PROFILE}_${REP}"
PCAP_FILE="/data/pcap_${SESSION_ID}.pcap"
LABELS_FILE="/data/labels_${SESSION_ID}.json"
SESSION_FILE="/data/session_${SESSION_ID}.json"
FEATURES_FILE="/data/features_${SESSION_ID}.csv"

export CLIENT_SEED_BENIGN CLIENT_SEED_A2
export SESSION_DURATION_S ATTACK_START_OFFSET_S ATTACK_DURATION_S WINDOW_S \
       ATTACK MODE COOKIE PROFILE REP MODE_TAG SERVER_PORT COAP_SCHEME \
       SESSION_ID PCAP_FILE LABELS_FILE SESSION_FILE FEATURES_FILE

[ $# -gt 0 ] || die "calistirilacak komut verilmedi"
exec "$@"
