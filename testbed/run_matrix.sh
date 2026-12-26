#!/bin/sh
# Toplu koşucu (iter 10; iter 14.2'de yineleme, saklama, ön denetim, durdurma). Oturumları sırayla koşar.
#
#   sh testbed/run_matrix.sh LISTE             koş ya da kaldığı yerden sürdür
#   sh testbed/run_matrix.sh --durum LISTE     ilerleme; hiçbir şeyi değiştirmez
#   sh testbed/run_matrix.sh --denetle LISTE   yalnız ön denetim; oturum başlatmaz
#   touch testbed/data/STOP                    o anki deneme bitince dur (sürdürmek: aynı koş komutu)
#
# Liste satırı:  ATTACK MODE COOKIE PROFILE REP [STACK]   (COOKIE boşsa "-"; STACK yoksa aiocoap; # yorum)
#
# Davranış:
#   - Biten oturumu atlar (data/done_<SESSION_ID>.ok).
#   - Oturum "bitti" sayılır <=> etiket dosyası bu koşuya ait, session JSON'da
#     tcpdump_dropped == 0 ve çıkarılan satır sayısı beklenen aralıkta (session.md).
#   - Teknik denetimden kalan oturum en çok 2 kez yinelenir (toplam 3 deneme). Kalan denemenin bütün
#     dosyaları data/failed/<SID>/tryN/ altına taşınır. Sayaç bu klasörlerdir: yeniden başlatınca sıfırlanmaz.
#   - Kesinti (kullanıcı, kapanan pencere, elektrik, Docker'ın durması) deneme SAYILMAZ; dosyaları
#     data/failed/<SID>/kesintiN/ altına taşınır. İkisi de data/failed/kayit.tsv'ye yazılır.
#   - confirmatory.txt için ön denetim: commit, dört imaj, liste özeti dondurma dosyasındakiyle aynı ve
#     çalışma ağacı temiz değilse koşu başlamaz. İmajlar ve kod her oturumdan önce yeniden denetlenir.
#   - GIT_COMMIT ve IMAGE_IDS'i dışa aktarır; capture bunları session JSON'a yazar.
set -u

ISLEM=kos
case "${1:-}" in --durum) ISLEM=durum; shift ;; --denetle) ISLEM=denetle; shift ;; esac
LIST=${1:?kullanim: sh run_matrix.sh [--durum|--denetle] liste.txt}
case "$LIST" in /*|?:*) ;; *) LIST="$(pwd)/$LIST" ;; esac
[ -f "$LIST" ] || { echo "liste yok: $LIST" >&2; exit 2; }
cd "$(dirname "$0")" || exit 1
MAX_TRY=3
VARSAYILAN_S=142          # ilk oturumlar bitene kadar süre tahmini (ölçülen ortalama)
FREEZE_REL=contracts/freeze_draft.md
IMAGES="coap-server capture iot-node pipeline"
LOGDIR=data/matrix_logs
FAILED=data/failed
KAYIT="$FAILED/kayit.tsv"
LOCK=data/run_matrix.lock
STOP=data/STOP
MASTER="$LOGDIR/run_matrix.log"
CONFIRM=0; [ "$(basename "$LIST")" = confirmatory.txt ] && CONFIRM=1

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" | tee -a "$MASTER"; }

cleanup() { docker compose --profile analysis down --remove-orphans >/dev/null 2>&1; }

# --- Plan: her satır "SID ATTACK MODE COOKIE PROFILE REP STACK" -------------------
PLAN=$(mktemp)
trap 'rm -f "$PLAN"' EXIT
tr -d '\r' < "$LIST" | awk '!/^[ \t]*(#|$)/ {
    st = ($6 == "" || $6 ~ /^#/) ? "aiocoap" : $6
    tag = ($2 == "dtls" ? "dtls-cookie-" $3 : $2) (st == "libcoap" ? "_libcoap" : "")
    print $1 "_" tag "_" $4 "_" $5, $1, $2, $3, $4, $5, st }' > "$PLAN"

say() {  # -> "TOPLAM BITEN VAZGECILEN KALAN ORTALAMA_S"
    awk -v d="data/done_" -v f="$FAILED/" -v m="$MAX_TRY" -v def="$VARSAYILAN_S" '{
        p = d $1 ".ok"; q = f $1 "/try" m "/neden.txt"; n++
        if ((getline l < p) > 0) { b++; if (match(l, /sure=[0-9]+/)) { s += substr(l, RSTART + 5, RLENGTH - 5); k++ } }
        else if ((getline l < q) > 0) v++
        close(p); close(q) }
        END { print n + 0, b + 0, v + 0, n - b - v, (k ? s / k : def) }' "$PLAN"
}
kalan() {
    say | awk '{ printf "KALAN %d/%d oturum, tahmini %.1f saat (biten %d, vazgecilen %d, ort %d s)\n", $4, $1, $4 * $5 / 3600, $2, $3, $5 }'
}

kosan_pid() {  # çalışan koşucunun pid'i; yoksa boş
    p=$(cat "$LOCK/pid" 2>/dev/null) || return 0
    [ -n "$p" ] && [ -r "/proc/$p/cmdline" ] && tr '\0' ' ' < "/proc/$p/cmdline" | grep -q run_matrix && echo "$p"
}

if [ "$ISLEM" = durum ]; then
    p=$(kosan_pid); [ -n "$p" ] && echo "KOSUYOR (pid $p)" || echo "KOSMUYOR"
    [ -f "$STOP" ] && echo "DURDURMA ISTENDI: o anki deneme bitince duracak"
    kalan
    if [ -f "$KAYIT" ]; then
        awk -F'\t' 'NR == FNR { split($0, a, " "); s[a[1]] = 1; next } $2 in s { c[$3]++ }
            END { printf "bu listede basarisiz deneme %d, kesinti %d (data/failed/kayit.tsv)\n", c["try"], c["kesinti"] }' "$PLAN" "$KAYIT"
    fi
    echo "son kayitlar:"; tail -n 6 "$MASTER" 2>/dev/null
    exit 0
fi

# --- Ön denetim (yalnız doğrulayıcı liste) -----------------------------------------
fz() { tr -d '\r' < "../$FREEZE_REL" | sed -n "s/^$1=//p" | head -1; }

imaj_denetimi() {
    for i in $IMAGES; do
        want=$(fz "$i"); got=$(docker image inspect -f '{{.Id}}' "testbed-$i" 2>/dev/null)
        [ -n "$want" ] && [ "$want" = "$got" ] || echo "imaj $i: dondurulan=${want:-yok} bulunan=${got:-yok}"
    done
}

on_denetim() {  # sorunları yazar; çıktı boşsa geçti
    X=$(fz commit)
    if [ -z "$X" ] || ! git cat-file -e "$X^{commit}" 2>/dev/null; then
        echo "commit: dondurma dosyasindaki '${X:-yok}' depoda bulunamadi"
    else
        # Dosya kendi commit'inin özetini içeremez: HEAD, X'ten yalnız dondurma dosyasında ayrılabilir.
        fark=$(git diff --name-only "$X" HEAD | grep -vxF "$FREEZE_REL" | tr '\n' ' ')
        [ -z "$fark" ] || echo "commit: HEAD dondurulan $X'ten farkli: $fark"
        eski=$(awk -v x="commit=$(echo "$X" | cut -c1-12)" '{ p = "data/done_" $1 ".ok"
            if ((getline l < p) > 0 && index(l, x) == 0) n++; close(p) } END { print n + 0 }' "$PLAN")
        [ "$eski" -eq 0 ] || echo "done: $eski oturum baska commit ile bitmis"
    fi
    kirli=$(git status --porcelain --untracked-files=no | tr '\n' ';')
    [ -z "$kirli" ] || echo "calisma agaci kirli: $kirli"
    yeni=$(git ls-files --others --exclude-standard -- common lists ../pipeline | tr '\n' ' ')
    [ -z "$yeni" ] || echo "calisma agaci kirli, izlenmeyen: $yeni"
    want=$(fz confirmatory.txt); got=$(tr -d '\r' < "$LIST" | sha256sum | cut -d' ' -f1)
    [ "$want" = "$got" ] || echo "liste SHA-256: dondurulan=${want:-yok} bulunan=$got"
    imaj_denetimi
}

oturum_denetimi() {  # her oturumdan önce: koşu sürerken imaj ya da kod değişti mi (belgeler serbest)
    git diff --quiet "$X" -- . ../pipeline || echo "kod dondurulan commit'ten farkli"
    imaj_denetimi
}

if [ "$ISLEM" = denetle ] || [ "$CONFIRM" -eq 1 ]; then
    [ "$CONFIRM" -eq 1 ] || { echo "on denetim yalniz confirmatory.txt icin"; exit 0; }
    sorun=$(on_denetim)
    if [ -n "$sorun" ]; then
        echo "ON DENETIM KALDI, kosu baslamadi:"; echo "$sorun" | sed 's/^/  - /'
        exit 3
    fi
    X=$(fz commit)
    echo "ON DENETIM GECTI: commit $(echo "$X" | cut -c1-12), dort imaj ve liste ozeti tutuyor, agac temiz"
    [ "$ISLEM" = kos ] || exit 0
fi

# --- Tek koşucu --------------------------------------------------------------------
mkdir -p "$LOGDIR" "$FAILED"
if ! mkdir "$LOCK" 2>/dev/null; then
    p=$(kosan_pid)
    [ -z "$p" ] || { echo "baska bir kosucu calisiyor (pid $p); baslamadi" >&2; exit 4; }
    log "eski kilit temizlendi (onceki kosucu kapanmis)"
fi
echo $$ > "$LOCK/pid"
trap 'rm -f "$PLAN" "$LOCK/pid"; rmdir "$LOCK" 2>/dev/null' EXIT

if [ "$CONFIRM" -eq 1 ]; then
    GIT_COMMIT=$(echo "$X" | cut -c1-12)   # kod commit'i; HEAD yalnız dondurma dosyasında farklı olabilir
else
    GIT_COMMIT=$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
    git diff --quiet HEAD -- . 2>/dev/null || GIT_COMMIT="${GIT_COMMIT}-dirty"
fi
IMAGE_IDS=""
for i in $IMAGES; do
    id=$(docker image inspect -f '{{.Id}}' "testbed-$i" 2>/dev/null | cut -c8-19)
    IMAGE_IDS="${IMAGE_IDS}${IMAGE_IDS:+,}$i=${id:-yok}"
done
export GIT_COMMIT IMAGE_IDS

# --- Deneme dosyaları ---------------------------------------------------------------
dosyalar() {  # SID -> bu oturumun diskteki bütün dosyaları (done hariç)
    for f in data/*_"$1".* data/*_"$1"_w*.csv data/warm_"$1"_*.ok "$LOGDIR/$1".try*; do
        [ -f "$f" ] || continue
        case "$f" in data/done_*) ;; *) echo "$f" ;; esac
    done
}

deneme_sayisi() {  # SID -> kaydedilmiş başarısız deneme sayısı
    k=0; while [ -d "$FAILED/$1/try$((k + 1))" ]; do k=$((k + 1)); done; echo "$k"
}

sakla() {  # SID try|kesinti NEDEN: dosyaları ayrı klasöre taşır, kaydeder; hiçbir şeyin üzerine yazmaz
    n=1; while [ -d "$FAILED/$1/$2$n" ]; do n=$((n + 1)); done
    hedef="$FAILED/$1/$2$n"
    mkdir -p "$hedef"
    simdi=$(date '+%Y-%m-%d %H:%M:%S')
    printf '%s\n%s\ncommit=%s imajlar=%s\n' "$3" "$simdi" "$GIT_COMMIT" "$IMAGE_IDS" > "$hedef/neden.txt"
    dosyalar "$1" | while read -r f; do mv -n "$f" "$hedef/"; done
    [ -f "$KAYIT" ] || printf 'zaman\toturum\ttur\tno\tcommit\tneden\n' > "$KAYIT"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$simdi" "$1" "$2" "$n" "$GIT_COMMIT" "$3" >> "$KAYIT"
    if [ -n "$(dosyalar "$1")" ]; then
        log "DURDU: $1 dosyalari tasinamadi ($hedef)"; exit 5
    fi
    log "SAKLANDI $hedef"
}

SID=""
kesildi() {
    trap '' INT TERM HUP
    log "KESILDI (sinyal) ${SID}"
    cleanup
    [ -z "$SID" ] || [ -f "data/done_$SID.ok" ] || [ -z "$(dosyalar "$SID")" ] || sakla "$SID" kesinti "kullanici kesti (sinyal)"
    log "$(kalan)"
    exit 130
}
trap kesildi INT TERM HUP

docker_var() { docker info >/dev/null 2>&1; }

dur_istendi() {
    [ -f "$STOP" ] || return 1
    rm -f "$STOP"          # aynı komut kaldığı yerden sürdürebilsin
    log "DURDU (STOP dosyasi)"; log "$(kalan)"
}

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

log "BASLADI liste=$LIST commit=$GIT_COMMIT HEAD=$(git rev-parse --short=12 HEAD) imajlar=$IMAGE_IDS"
[ ! -f "$STOP" ] || { rm -f "$STOP"; log "onceden kalan STOP dosyasi silindi"; }
log "$(kalan)"

# Plan fd 3'ten okunur: döngü içindeki docker komutları stdin'i tüketemesin.
while read -r sid ATTACK MODE COOKIE PROFILE REP STACK <&3; do
    [ "$COOKIE" = "-" ] && COOKIE=""
    DONE="data/done_${sid}.ok"
    [ ! -f "$DONE" ] || continue
    export ATTACK MODE COOKIE PROFILE REP STACK
    n=$(deneme_sayisi "$sid")
    if [ "$n" -ge "$MAX_TRY" ]; then log "ATLANDI (vazgecilmis, $n deneme) $sid"; continue; fi
    while [ "$n" -lt "$MAX_TRY" ]; do
        ! dur_istendi || exit 0
        docker_var || { log "DURDU: Docker'a erisilemiyor; deneme sayilmadi"; log "$(kalan)"; exit 6; }
        if [ "$CONFIRM" -eq 1 ]; then
            sorun=$(oturum_denetimi)
            [ -z "$sorun" ] || { log "DURDU: $(echo "$sorun" | tr '\n' ';')"; log "$(kalan)"; exit 3; }
        fi
        SID=$sid
        if [ -n "$(dosyalar "$SID")" ]; then      # sinyal yakalanamadan kapanmış (pencere, elektrik)
            cleanup
            sakla "$SID" kesinti "yarim kalmis denemenin dosyalari bulundu"
        fi
        n=$((n + 1))
        if res=$(attempt "$SID" "$LOGDIR/${SID}.try$n"); then
            echo "$res commit=$GIT_COMMIT" > "$DONE"
            log "BITTI $SID (deneme $n) $res"
            break
        fi
        if ! docker_var; then                     # makine sorunu: oturumun denemesi harcanmaz
            sakla "$SID" kesinti "Docker durdu ($res)"
            log "DURDU: Docker'a erisilemiyor"; log "$(kalan)"; exit 6
        fi
        log "BASARISIZ $SID (deneme $n/$MAX_TRY): $res"
        sakla "$SID" try "$res"
        n=$(deneme_sayisi "$SID")
        [ "$n" -lt "$MAX_TRY" ] || log "VAZGECILDI $SID ($n deneme basarisiz)"
    done
    SID=""
    log "$(kalan)"
done 3< "$PLAN"
! dur_istendi || exit 0
log "LISTE SONU"
