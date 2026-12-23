pcap_<saldiri>_<mod>_<profil>_<tekrar>.pcap

<saldiri>: amplification | fuzzing | reject | observe
<mod>: nosec | oscore | dtls-cookie-off | dtls-cookie-on
<profil>: p1 | p2 | p3 (p3 henüz uygulanmadı; anlam: session.md)
<tekrar>: r1…r40

Ad elle yazılmaz: ATTACK, MODE, COOKIE, PROFILE ve REP'ten testbed/common/session.sh türetir (bkz. session.md).
<saldiri> ilk alandır: aynı mod+profil+rep'te iki saldırı sınıfı ayrı dosyalara yazılsın ve çakışmasın.
Aynı oturumun diğer dosyaları: session_<id>.json (zaman çizelgesi), labels_<id>.json, features_<id>.csv.
