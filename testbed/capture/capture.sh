#!/bin/sh
# Oturumun saati: tcpdump'ı başlatır, start_ts'i yazar, SESSION_DURATION_S + 5 sn
# sonra yakalamayı bitirir. Bu konteynerin çıkışı oturumun bitişidir
# (docker compose up --exit-code-from capture).
set -eu

rm -f "$SESSION_FILE"   # önceki koşudan kalan zaman çizelgesi kullanılmasın

# -B 65536: 64 MiB çekirdek tamponu. -U yok: Windows/macOS bind mount'unda paket
# başına yazma ~%20 paket düşürüyordu.
tcpdump -i eth0 -B 65536 -w "$PCAP_FILE" "udp port $SERVER_PORT" &
TCPDUMP=$!

stop_capture() {
    kill -INT "$TCPDUMP" 2>/dev/null || true
    wait "$TCPDUMP" || true
}
trap 'stop_capture; exit 143' TERM INT

sleep 2
kill -0 "$TCPDUMP" 2>/dev/null || { echo "tcpdump baslamadi" >&2; exit 1; }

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
  "repetition": "$REP",
  "server_port": $SERVER_PORT,
  "window_s": $WINDOW_S,
  "session_duration_s": $SESSION_DURATION_S,
  "attack_start_offset_s": $ATTACK_START_OFFSET_S,
  "attack_duration_s": $ATTACK_DURATION_S,
  "start_ts": $START,
  "end_ts": $END
}
JSON
mv "$SESSION_FILE.tmp" "$SESSION_FILE"   # okuyanlar yarım dosya görmesin
echo "Oturum basladi: $SESSION_ID (port $SERVER_PORT, ${SESSION_DURATION_S} sn)"

# sleep arka planda + wait: TERM gelirse trap hemen çalışsın
sleep $((SESSION_DURATION_S + 5)) & wait $!
stop_capture

if [ -f "$LABELS_FILE" ] && [ "$(stat -c %Y "$LABELS_FILE")" -ge "$START" ]; then
    echo "Oturum bitti: $PCAP_FILE, $LABELS_FILE"
else
    echo "HATA: bu oturuma ait etiket dosyasi yok: $LABELS_FILE" >&2
    exit 1
fi
