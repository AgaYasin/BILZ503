pcap_<mod>_<profil>_<tekrar>.pcap

<mod>: nosec | oscore | dtls-cookie-off | dtls-cookie-on (dikey dilimde nosec ve dtls-cookie-on/off; oscore henüz yok)
<profil>: p1 | p2 | p3 (dikey dilimde yalnızca p1)
<tekrar>: r1…r5 (dikey dilimde yalnızca r1)

Ad elle yazılmaz: MODE, COOKIE, PROFILE ve REP'ten testbed/common/session.sh türetir (bkz. session.md).
Aynı oturumun diğer dosyaları: session_<id>.json (zaman çizelgesi), labels_<id>.json, features_<id>.csv.
