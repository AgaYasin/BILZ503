pcap_<saldiri>_<mod>_<profil>_<tekrar>.pcap

<saldiri>: amplification | fuzzing
<mod>: nosec | oscore | dtls-cookie-off | dtls-cookie-on (oscore henüz yok)
<profil>: p1 | p2 | p3 (dikey dilimde yalnızca p1)
<tekrar>: r1…r5 (dikey dilimde yalnızca r1)

Ad elle yazılmaz: ATTACK, MODE, COOKIE, PROFILE ve REP'ten testbed/common/session.sh türetir (bkz. session.md).
<saldiri> ilk alandır: aynı mod+profil+rep'te iki saldırı sınıfı ayrı dosyalara yazılsın ve çakışmasın.
Aynı oturumun diğer dosyaları: session_<id>.json (zaman çizelgesi), labels_<id>.json, features_<id>.csv.
