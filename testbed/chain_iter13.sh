#!/bin/sh
# Iter 13 gece zinciri: ana koşunun bitmesini bekle -> 45 oturum denetimi -> kapı 3 (60 sham) ->
# gate_sham.py -> yalnız GEÇERSE 13.4 provası (36). Koşu sırasında analiz yok. Her sorunda DURUR.
#   sh chain_iter13.sh            zinciri çalıştırır
#   sh chain_iter13.sh denetle LISTE   yalnız tamlık denetimi (yan etkisiz)
set -u
cd "$(dirname "$0")" || exit 1
EXP_COMMIT=6531207a5c4c
EXP_IMAGES="coap-server=867c317f9908,capture=89868a8ad22b,iot-node=98c2fb248a43,pipeline=c257d70d7a24"
MASTER=data/matrix_logs/run_matrix.log
CLOG=data/matrix_logs/chain_iter13.log
LOCK=data/matrix_logs/chain_iter13.lock
OUT=/data/results/i13_gate
unset ATTACK MODE COOKIE PROFILE REP STACK

clog() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" | tee -a "$CLOG"; }
stop() { clog "DUR: $*"; rm -rf "$LOCK"; exit 1; }

sid_of() {  # liste satırı -> SESSION_ID (run_matrix.sh ile aynı kural)
    case "$2" in dtls) t="dtls-cookie-$3" ;; *) t=$2 ;; esac
    [ "${6:-aiocoap}" = libcoap ] && t="${t}_libcoap"
    echo "$1_${t}_$4_$5"
}

check_list() {  # LISTE -> eksik/uyumsuz oturumları yazar; hepsi tamsa 0
    bad=0; n=0
    while read -r a m c p r s <&4; do
        case "$a" in ''|'#'*) continue ;; esac
        sid=$(sid_of "$a" "$m" "$c" "$p" "$r" "$s"); n=$((n + 1)); why=""
        [ -f "data/done_$sid.ok" ] || why="done yok"
        for k in "pcap_$sid.pcap" "labels_$sid.json" "session_$sid.json" "features_$sid.csv" "packets_$sid.csv"; do
            [ -s "data/$k" ] || why="$why $k yok"
        done
        if [ -z "$why" ]; then
            grep -q "\"git_commit\": \"$EXP_COMMIT\"" "data/session_$sid.json" || why="$why commit farkli"
            grep -q "\"image_ids\": \"$EXP_IMAGES\"" "data/session_$sid.json" || why="$why imaj farkli"
            grep -q '"tcpdump_dropped": 0$' "data/session_$sid.json" || why="$why dusen paket"
        fi
        [ -z "$why" ] || { bad=$((bad + 1)); echo "  EKSIK $sid: $why" | tee -a "$CLOG"; }
    done 4< "$1"
    echo "  $1: $n satir, $bad eksik" | tee -a "$CLOG"
    [ "$bad" -eq 0 ] && [ "$n" -gt 0 ]
}

guard() {  # test yatağı kodu ve imajlar beklenen mi
    [ "$(git rev-parse --short=12 HEAD)" = "$EXP_COMMIT" ] || stop "HEAD degisti"
    git diff --quiet HEAD -- . || stop "testbed/ altinda izlenen dosya degismis"
    cur=""
    for img in coap-server capture iot-node pipeline; do
        cur="$cur${cur:+,}$img=$(docker image inspect -f '{{.Id}}' "testbed-$img" 2>/dev/null | cut -c8-19)"
    done
    [ "$cur" = "$EXP_IMAGES" ] || stop "imaj degismis: $cur"
}

if [ "${1:-}" = denetle ]; then CLOG=/dev/null; check_list "$2"; exit $?; fi

mkdir "$LOCK" 2>/dev/null || { clog "zincir zaten calisiyor ($LOCK)"; exit 1; }
clog "ZINCIR BASLADI commit=$EXP_COMMIT"

# a) ana koşu: bu listenin BASLADI satırından sonra LISTE SONU gelene kadar bekle
main_done() { awk '/BASLADI liste=.*iter13_main/ {s=1} /BASLADI/ && !/iter13_main/ {s=0} s && /LISTE SONU/ {d=1} END {exit !d}' "$MASTER"; }
w=0
until main_done; do
    [ "$w" -lt 180 ] || stop "ana kosu 3 saatte bitmedi"
    grep -q KESILDI "$MASTER" && stop "ana kosu kesildi"
    sleep 60; w=$((w + 1))
done
clog "a) ana kosu bitti; 45 oturum denetimi"
check_list lists/iter13_main.txt || stop "ana kosu tam degil"
clog "a) TAMAM 45/45"

# b) eski sham (küçük deneme r1) arşive: kapının 60 oturumu baştan koşulur
guard
A=data/archive_i13_trial_sham; mkdir -p "$A"
for f in data/*_sham_*; do [ -f "$f" ] && mv "$f" "$A/"; done
cp data/matrix_logs/sham_*.log "$A/"
clog "b) eski sham dosyalari arsivlendi: $(ls "$A" | wc -l) dosya; kapi 3 kosusu basliyor"
sh run_matrix.sh lists/iter13_gate.txt > /dev/null 2>&1
check_list lists/iter13_gate.txt || stop "kapi 3 oturumlari tam degil; kapi hesaplanmadi"
clog "b) TAMAM 60/60"

# c) kapı hesabı (ölçüt gate_sham.py içinde: A ve A+M+B, üç kip, 0,44-0,56)
guard
REPS=$(seq -s, -f 'r%g' 1 20)
MSYS_NO_PATHCONV=1 docker compose --profile analysis run --rm -T --entrypoint python evaluate \
    gate_sham.py --reps "$REPS" --out "$OUT" > data/matrix_logs/gate3.log 2>&1 < /dev/null
rc=$?
grep -E '^KAPI ' data/matrix_logs/gate3.log | tee -a "$CLOG"
[ "$rc" -eq 0 ] || stop "kapi hesaplanamadi rc=$rc"
grep -q '^KAPI GECTI: 6/6' data/matrix_logs/gate3.log || stop "kapi 3 gecmedi"
clog "c) KAPI 3 GECTI"

# d) prova
guard
clog "d) prova kosusu basliyor (36 oturum)"
sh run_matrix.sh lists/iter13_rehearsal.txt > /dev/null 2>&1
check_list lists/iter13_rehearsal.txt || stop "prova tam degil"
clog "d) TAMAM 36/36"
clog "ZINCIR BITTI"
rm -rf "$LOCK"
