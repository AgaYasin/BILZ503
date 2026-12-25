#!/bin/sh
# Toplu koşucu (iter 10). Liste dosyasındaki oturumları sırayla koşar.
#
#   sh testbed/run_matrix.sh liste.txt
#
# Liste satırı:  ATTACK MODE COOKIE PROFILE REP [STACK]   (COOKIE boşsa "-"; STACK yoksa aiocoap; # yorum)
#   reject nosec - p2 r1
#   reject dtls on p3 r2
#
# Davranış:
#   - Biten oturumu atlar (data/done_<SESSION_ID>.ok). Kesilip yeniden başlatılınca
#     kaldığı yerden sürer: yarım kalan oturumun işareti olmadığı için baştan koşulur.
#   - Oturum "bitti" sayılır <=> etiket dosyası bu koşuya ait, session JSON'da
#     tcpdump_dropped == 0 ve çıkarılan satır sayısı beklenen aralıkta (session.md).
#   - Başarısız oturumu BİR kez yeniler; ikinci başarısızlık loglanır ve sıradakine geçilir.
#   - Her denemeden önce ve sonra kapsayıcı kalıntılarını temizler (compose down).
#   - GIT_COMMIT ve IMAGE_IDS'i dışa aktarır; capture bunları session JSON'a yazar.
set -u

LIST=${1:?kullanim: sh run_matrix.sh liste.txt}
case "$LIST" in /*|?:*) ;; *) LIST="$(pwd)/$LIST" ;; esac
cd "$(dirname "$0")" || exit 1
LOGDIR=data/matrix_logs
mkdir -p "$LOGDIR"
MASTER="$LOGDIR/run_matrix.log"

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" | tee -a "$MASTER"; }

cleanup() { docker compose --profile analysis down --remove-orphans >/dev/null 2>&1; }
trap 'log "KESILDI (sinyal)"; cleanup; exit 130' INT TERM

GIT_COMMIT=$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
git diff --quiet HEAD -- . 2>/dev/null || GIT_COMMIT="${GIT_COMMIT}-dirty"
IMAGE_IDS=""
for img in testbed-coap-server testbed-capture testbed-iot-node testbed-pipeline; do
    id=$(docker image inspect -f '{{.Id}}' "$img" 2>/dev/null | cut -c8-19)
    IMAGE_IDS="${IMAGE_IDS}${IMAGE_IDS:+,}${img#testbed-}=${id:-yok}"
done
export GIT_COMMIT IMAGE_IDS
log "BASLADI liste=$LIST commit=$GIT_COMMIT imajlar=$IMAGE_IDS"

rows_ok() {  # ATTACK ROWS
    case "$1" in
        amplification) [ "$2" -ge 180 ] && [ "$2" -le 200 ] ;;
        *)             [ "$2" -ge 155 ] && [ "$2" -le 195 ] ;;
    esac
}

attempt() {  # SID LOGPREFIX -> 0 bitti, 1 başarısız (sebep stdout'a)
    sid=$1; lp=$2
    start=$(date +%s)
    cleanup
    docker compose up --abort-on-container-exit --exit-code-from capture > "$lp.run.log" 2>&1 < /dev/null
    rc=$?
    docker compose --profile analysis run --rm -T pipeline > "$lp.extract.log" 2>&1 < /dev/null
    cleanup
    [ "$rc" -eq 0 ] || { echo "compose rc=$rc"; return 1; }
    lf="data/labels_${sid}.json"; sf="data/session_${sid}.json"
    [ -f "$lf" ] && [ "$(stat -c %Y "$lf")" -ge "$start" ] || { echo "etiket yok/eski"; return 1; }
    dropped=$(sed -n 's/.*"tcpdump_dropped": *\(-\{0,1\}[0-9]*\).*/\1/p' "$sf")
    [ "$dropped" = "0" ] || { echo "dusen paket=$dropped"; return 1; }
    rows=$(grep '^EXTRACT' "$lp.extract.log" | sed -n 's/.*rows=\([0-9]*\).*/\1/p')
    [ -n "$rows" ] || { echo "cikarim basarisiz"; return 1; }
    rows_ok "$ATTACK" "$rows" || { echo "satir sayisi aralik disi: $rows"; return 1; }
    echo "rows=$rows dropped=0 sure=$(( $(date +%s) - start ))s"
    return 0
}

# Liste fd 3'ten okunur: döngü içindeki docker komutları stdin'i tüketemesin.
CLEAN_LIST=$(mktemp)
tr -d '\r' < "$LIST" > "$CLEAN_LIST"
while read -r ATTACK MODE COOKIE PROFILE REP STACK <&3; do
    case "$ATTACK" in ''|'#'*) continue ;; esac
    [ "$COOKIE" = "-" ] && COOKIE=""
    STACK=${STACK:-aiocoap}   # 6. sütun isteğe bağlı (iter 12.3)
    case "$MODE" in dtls) TAG="dtls-cookie-$COOKIE" ;; *) TAG="$MODE" ;; esac
    case "$STACK" in libcoap) TAG="${TAG}_libcoap" ;; esac
    SID="${ATTACK}_${TAG}_${PROFILE}_${REP}"
    DONE="data/done_${SID}.ok"
    if [ -f "$DONE" ]; then log "ATLANDI (bitmis) $SID"; continue; fi
    export ATTACK MODE COOKIE PROFILE REP STACK
    ok=0
    for n in 1 2; do
        res=$(attempt "$SID" "$LOGDIR/${SID}.try$n")
        if [ $? -eq 0 ]; then
            echo "$res commit=$GIT_COMMIT" > "$DONE"
            log "BITTI $SID (deneme $n) $res"
            ok=1; break
        fi
        log "BASARISIZ $SID (deneme $n): $res"
    done
    [ "$ok" -eq 1 ] || log "VAZGECILDI $SID (iki deneme basarisiz)"
done 3< "$CLEAN_LIST"
rm -f "$CLEAN_LIST"
log "LISTE SONU"
