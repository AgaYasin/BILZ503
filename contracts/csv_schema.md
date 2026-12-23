Sütun grubu	Ön ek	Örnek sütunlar	Hangi modda
Kimlik	—	session_id, attack, mode, profile, repetition, granularity, window_index, source	Hepsi
A — jenerik akış	A_	A_pkt_count, A_byte_count, A_duration, A_iat_mean, A_dir_ratio	Hepsi
B — CoAP option	B_	B_parse_ok, B_code, B_type, B_opt_count, B_opt_unknown_count, B_opt_repeat_count, B_opt_badlen_count, B_uri_path_depth, B_uri_path_len, B_query_count, B_payload_len, B_observe_present, B_block_present	Hepsi (DTLS'te dejenere; OSCORE'da yalnız dış katman)
M — metadata	M_	M_size_mean, M_size_std, M_timing_mean	(henüz yok)
C — DTLS	C_	C_handshake_count, C_clienthello_retries	(henüz yok)
Etiket	—	label	Hepsi

Kimlik sütunları modele girmez. attack = amplification | fuzzing | reject | observe | sham. mode = MODE_TAG (nosec | oscore | dtls-cookie-on | dtls-cookie-off). window_index, oturum ızgarasındaki pencere sırasıdır. source = benign | A2: analiz ve kaynak bazlı değerlendirme içindir, öznitelik değildir.

A_ : jenerik akış öznitelikleri. IP, port, MAC, mutlak zaman ve TTL içermez.
B_ : CoAP mesajının option YAPISI/semantiği; UDP payload aiocoap ile parse edilebilirse dolu, edilemezse (DTLS) dejenere (B_parse_ok=0, diğerleri 0). B_parse_ok = penceredeki paketlerin parse olma oranı. Anomali sayımları (unknown/repeat/badlen) kova başına MAX, code/type/opt_count/payload ortalama. KİMLİK/SAYAÇ İÇERMEZ: token, token-length, Message-ID, Partial IV, sıra/sayaç hariç.
pipeline hem A_ hem B_ sütunlarını bir izin listesiyle (FORBIDDEN_TOKENS: ip/port/mac/ttl/zaman/token/tkl/mid/msgid/seq/piv/...) kontrol eder; yasak belirteç içeren öznitelik varsa assert ile durur.
B_observe_present / B_block_present: Observe(6) ve Block1/Block2(27/23) option'ının kovada VARLIĞI (0/1, MAX). Değerleri (Observe sıra numarası, blok numarası) sayaç niteliğindedir ve OKUNMAZ (H4).
DTLS el sıkışması dışlama: UDP payload'u DTLS handshake (22) veya ChangeCipherSpec (20) kaydı olan paketi içeren (akış, pencere) kovaları CSV'ye YAZILMAZ ve değerlendirmeye girmez; tüm sınıflarda uygulanır. El sıkışma oturum başında (benign fazda) olduğundan tutulursa etiketi ele verir. Dışlanan sayı pipeline çıktısında ("DTLS el sikismasi iceren pencere") ve ABLATION satırında (hs_excl=benign/attack) raporlanır. NoSec/OSCORE'da eşleşme olmaz (geçerli CoAP'ın ilk baytı 0x40-0x7F).
