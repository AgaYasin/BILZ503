#!/bin/sh
# Oturumun saati: tcpdump'ı başlatır, start_ts'i yazar, SESSION_DURATION_S + 5 sn
# sonra yakalamayı bitirir. Bu konteynerin çıkışı oturumun bitişidir
# (docker compose up --exit-code-from capture).
set -eu

rm -f "$SESSION_FILE"   # önceki koşudan kalan zaman çizelgesi kullanılmasın
# Isınma işaretleri (iter 11.2): iki düğüm de ısınmayı (4 x 1000 istek) bitirince yazar.
WARM_DIR=$(dirname "$SESSION_FILE")
rm -f "$WARM_DIR/warm_${SESSION_ID}_benign.ok" "$WARM_DIR/warm_${SESSION_ID}_a2.ok"
CAP_T0=$(date +%s)

# -B 65536: 64 MiB çekirdek tamponu. -U yok: Windows/macOS bind mount'unda paket
# başına yazma ~%20 paket düşürüyordu.
# tcpdump istatistikleri (düşen paket) stderr'e yazılır: dosyaya alınır, sonda JSON'a eklenir.
tcpdump -i eth0 -B 65536 -w "$PCAP_FILE" "udp port $SERVER_PORT" 2> /tmp/tcpdump.err &
TCPDUMP=$!

stop_capture() {
    kill -INT "$TCPDUMP" 2>/dev/null || true
    wait "$TCPDUMP" || true
}
trap 'stop_capture; exit 143' TERM INT

sleep 2
kill -0 "$TCPDUMP" 2>/dev/null || { echo "tcpdump baslamadi" >&2; exit 1; }

# Oturum saati iki düğüm de ısınmayı bitirince başlar (en çok WARMUP_TIMEOUT_S bekler).
WARMUP_TIMEOUT_S=${WARMUP_TIMEOUT_S:-300}
w=0
for role in benign a2; do
    f="$WARM_DIR/warm_${SESSION_ID}_$role.ok"
    while ! { [ -f "$f" ] && [ "$(stat -c %Y "$f")" -ge "$CAP_T0" ]; }; do
        [ "$w" -lt "$WARMUP_TIMEOUT_S" ] || { echo "HATA: isinma isareti gelmedi: $f" >&2; stop_capture; exit 1; }
        sleep 1; w=$((w + 1))
    done
done
echo "Isinma bitti (iki dugum), bekleme ~${w} sn"
# start_ts tam saniyeye aşağı yuvarlanır (date +%s). 1 sn beklenmezse ısınmanın son
# istekleri t>=0'a düşüyordu (iter 11.2 küçük deneme). 1 sn sonra floor(now) >= işaret anı.
sleep 1

START=$(date +%s)
END=$((START + SESSION_DURATION_S))
COOKIE_JSON=null; [ -n "$COOKIE" ] && COOKIE_JSON="\"$COOKIE\""
cat > "$SESSION_FILE.tmp" <<JSON
{
  "session_id": "$SESSION_ID",
  "attack": "$ATTACK",
  "mode": "$MODE",
  "cookie": $COOKIE_JSON,
  "mode_tag": "$MODE_TAG",
  "profile": "$PROFILE",
  "stack": "$STACK",
  "repetition": "$REP",
  "server_port": $SERVER_PORT,
  "window_s": $WINDOW_S,
  "session_duration_s": $SESSION_DURATION_S,
  "attack_duration_s": $ATTACK_DURATION_S,
  "block_s": $BLOCK_S,
  "block_pattern": "$BLOCK_PATTERN",
  "start_ts": $START,
  "end_ts": $END,
  "client_seed_benign": "$CLIENT_SEED_BENIGN",
  "client_seed_a2": "$CLIENT_SEED_A2",
  "git_commit": "${GIT_COMMIT:-unknown}",
  "image_ids": "${IMAGE_IDS:-unknown}"
}
JSON
mv "$SESSION_FILE.tmp" "$SESSION_FILE"   # okuyanlar yarım dosya görmesin
echo "Oturum basladi: $SESSION_ID (port $SERVER_PORT, ${SESSION_DURATION_S} sn)"

# sleep arka planda + wait: TERM gelirse trap hemen çalışsın
sleep $((SESSION_DURATION_S + 5)) & wait $!
stop_capture
cat /tmp/tcpdump.err
DROPPED=$(sed -n 's/^\([0-9][0-9]*\) packets\{0,1\} dropped by kernel.*/\1/p' /tmp/tcpdump.err | head -1)
DROPPED=${DROPPED:--1}
# Düşen paket sayısını oturum JSON'una ekle (son "}" öncesine), atomik değiştir.
sed '$d' "$SESSION_FILE" | sed '$s/$/,/' > "$SESSION_FILE.tmp"
printf '  "tcpdump_dropped": %s\n}\n' "$DROPPED" >> "$SESSION_FILE.tmp"
mv "$SESSION_FILE.tmp" "$SESSION_FILE"

if [ -f "$LABELS_FILE" ] && [ "$(stat -c %Y "$LABELS_FILE")" -ge "$START" ]; then
    echo "Oturum bitti: $PCAP_FILE, $LABELS_FILE"
else
    echo "HATA: bu oturuma ait etiket dosyasi yok: $LABELS_FILE" >&2
    exit 1
fi
