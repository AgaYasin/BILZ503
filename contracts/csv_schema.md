Sütun grubu	Ön ek	Örnek sütunlar	Hangi modda
Kimlik	—	session_id, mode, profile, repetition, granularity, window_index, source	Hepsi
A — jenerik akış	A_	A_pkt_count, A_byte_count, A_duration, A_iat_mean, A_dir_ratio	Hepsi
M — metadata	M_	M_size_mean, M_size_std, M_timing_mean	Hepsi
B — CoAP	B_	B_msg_type, B_method_code, B_option_count	NoSec, OSCORE (kısmi)
C — DTLS	C_	C_handshake_count, C_clienthello_retries	DTLS
Etiket	—	label	Hepsi

Kimlik sütunları modele girmez. mode = MODE_TAG (nosec | dtls-cookie-on | dtls-cookie-off). window_index, oturum ızgarasındaki pencere sırasıdır. source = benign | A2: analiz ve kaynak bazlı değerlendirme içindir, öznitelik değildir.
A_ öznitelikleri IP, port, MAC, mutlak zaman ve TTL içermez; pipeline bunu bir izin listesiyle kontrol eder.
