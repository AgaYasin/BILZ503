# libcoap istemci fizibilite spike'ı (iterasyon 11a)

Yalnız inceleme. Oturum koşmaz, veri kümesine girmez. Mevcut istemci, saldırgan, sunucu, session.sh ve pipeline değişmedi. Sunucu mevcut `testbed-coap-server` imajı (PROFILE=p2); session.sh'siz doğrudan java ile başlatılıyor.

## Sürüm
- libcoap **v4.3.5b** (rc değil), commit `851533c3cf63d16984d370ce39d586ecb3694971`. Statik derleme, CMake: `ENABLE_DTLS=ON DTLS_BACKEND=openssl ENABLE_OSCORE=ON`.
- TLS arka ucu: OpenSSL 3.0.22 (Debian bookworm; `coap_get_tls_library_version` = 0x30000160).
- Çalışma anında `coap_oscore_is_supported()=1`, `coap_dtls_is_supported()=1`.
- DTLS: OpenSSL varsayılan şifre listesiyle sunucu ServerHello'da 0xC0A8 = TLS_PSK_WITH_AES_128_CCM_8 seçti; ek ayar gerekmedi. Uygulama verisi kaydı = CoAP + 16 B (8 açık nonce + 8 etiket; CCM_8 ile tutarlı).

## Dosyalar
- `Dockerfile`: libcoap derlemesi + istemci.
- `client.c`: tek süreç, tek oturum, 20 istek.
  - Anahtarlar yalnız çalışma anında `/run/secrets/{dtls_psk,oscore_master_secret}` dosyasından okunuyor; kodda, logda ve repoda yoklar.
  - OSCORE: sender 01, recipient 00, AES-CCM-16-64-128 (10), HKDF-SHA-256 (-10), boş salt. Benign istemciyle aynı.
  - DTLS kimliği `client1`.
- `docker-compose.yml`: sunucu + tcpdump + istemci.
  - `MODE=nosec|oscore|dtls`, `COOKIE=on`, `DUP_MODE=optlist|addopt|parse`, `LOG_INFO=1`.
  - pcap'ler ve loglar `testbed/data/spike_libcoap/` altına yazılıyor (repoya girmez).
- `analyze_pcap.py`: bağımlılıksız pcap çözümleyici. Basılanlar: yön, çerçeve boyutu, tip/kod, token uzunluğu, option sırası, OSCORE bayrak/PIV/kid, DTLS kayıtları. Yük ve anahtar basılmaz.

Çalıştırma (testbed/ içinden):
```
MODE=oscore docker compose -f spike-libcoap/docker-compose.yml up --build --abort-on-container-exit --exit-code-from spike-client
docker compose -f spike-libcoap/docker-compose.yml down
python -I spike-libcoap/analyze_pcap.py data/spike_libcoap/oscore_optlist.pcap 172.31.0.20
```

## İstekler (her kipte, tek oturumda, sırayla)
| tür | içerik | adet |
|---|---|---|
| a | GET /time + tek Uri-Query dolgusu ("x" × 20..24; G3 için her istekte +1) | 5 |
| b | a + Observe=0 (dolgu 20) | 5 |
| c | `attacker_a2.py` `fuzz_options` varyantları 0..4 (dolgu 20) | 5 |
| d | bilinmeyen kritik option 71 = 0x01 (dolgu 20) | 5 |

Hepsi CON. İstekler arasında yanıt beklenip 0,3 s duruluyor.

## Sonuç tablosu (varsayılan ayar: `coap_add_optlist_pdu`)
Boyutlar çerçeve boyutu (B, Ethernet dahil). İstemci kodu = istemcinin çözdüğü yanıt kodu (OSCORE'da iç kod). Option sırası telde, numara:uzunluk.

| kip | tür | istemci kodu | dış kod | istek B | yanıt B | istek option sırası |
|---|---|---|---|---|---|---|
| nosec | a | 2.05 ×5 | 2.05 | 74, 75, 76, 77, 78 | 75–84 (p2 rastgele yük) | 11:4 15:20..24 |
| nosec | b | 2.05 ×5 | 2.05 (+Observe) | 75 ×5 | 68–97 | 6:0 11:4 15:20 |
| nosec | c | 2.05 ×5 | 2.05 | 78, **53**, 83, 81, **53** | 70–95 | v0 11 15 100:2 · **v1 11 12:0** · v2 11 15 100 102 104 106 · v3 11 15 70 72 74 · **v4 11 12:0** |
| nosec | d | 4.02 ×5 | 4.02 | 77 ×5 | 92 ×5 | 11:4 15:20 71:1 |
| oscore | a | 2.05 ×5 | 2.04 | 88, 89, 90, 91, 92 | 91–106 | dış: 9:3 (POST) |
| oscore | b | 2.05 ×5 | 2.04 (+Observe, PIV) | 90 ×5 | 100–106 | dış: 6:0 9:3 (FETCH) |
| oscore | c | 2.05 ×5 | 2.04 | 92, **67**, 97, 95, **67** | 79–101 | dış: 9:3 |
| oscore | d | 4.02 ×5 | 2.04 | 91 ×5 | 103 ×5 | dış: 9:3 |
| dtls | a | 2.05 ×5 | (şifreli) | 103, 104, 105, 106, 107 | 93–118 | — |
| dtls | b | 2.05 ×5 | | 104 ×5 | 98–119 | — |
| dtls | c | 2.05 ×5 | | 107, **82**, 112, 110, **82** | 95–122 | — |
| dtls | d | 4.02 ×5 | | 106 ×5 | 121 ×5 | — |

Sunucu sayacı `REJECT_CRIT_COUNT` her kipte 5: 4.02 sunucunun rejectIfUnknownCritical yolundan geliyor. `OBSERVE_RELATIONS /time=5` her kipte: libcoap kayıtları kapatmıyor (iptal ya da RST yok).

**c varyantı 1 ve 4 bozuk gidiyor** (kalın satırlar). İkinci Content-Format (12) eklenemiyor. libcoap `coap_add_option_internal` → `coap_option_check_repeatable` tekrarı reddediyor; INFO düzeyindeki mesaj: `Option number 12 is not defined as repeatable - dropped`. `coap_add_optlist_pdu` bu noktada 0 döndürüp kalan option'ları da eklemiyor: Uri-Query ve varyant 4'te option 100 düşüyor. Sunucu yine 2.05 dönüyor, ama gönderilen istek varyant değil.

### Başarısız durum için denenen iki ayar
| ayar | nosec | oscore | dtls |
|---|---|---|---|
| 1: `coap_add_option` ile tek tek, sıralı (`DUP_MODE=addopt`) | ikinci 12 düşüyor, kalanlar ekleniyor: v1 `11 12 15`, v4 `11 12 15 100`. Aynı INFO mesajı. TUTMADI | aynı. TUTMADI | aynı. TUTMADI |
| 2: ham bayt + `coap_pdu_parse` (`DUP_MODE=parse`) | v1 `11:4 12:0 12:0 15:20` (76 B), v4 `11:4 12:0 12:0 15:20 100:1` (79 B); 2.05. TUTTU | v1 ve v4 GÖNDERİLEMEDİ: `Option number 12 is not defined as repeatable - dropped` + `WARN OSCORE: PDU could not be encrypted`; `coap_send` geçersiz MID döndü. Diğer 18 istek normal. TUTMADI | kayıt 50 ve 53 B = NoSec CoAP + 16; 2.05. TUTTU |

Sebep (kaynaktan okundu, yama yok): OSCORE koruması iç PDU'yu option'ları yeniden ekleyerek kuruyor ve aynı tekrar denetimine takılıyor.

## Kabul ölçütleri
- **G1 (a, b, c 2.05; d 4.02; üç kip):**
  - a, b, d üç kipte tuttu (20/20 yanıt; d'de sunucu sayacı 5).
  - c'nin beş varyantı yalnız NoSec ve DTLS'te ayar 2 ile doğru gidip 2.05 aldı.
  - **OSCORE'da varyant 1 ve 4 (tekrarlanan Content-Format) iki ayarla da gönderilemedi. G1 OSCORE'da TUTMADI.**
  - Varsayılan ayarda c 2.05 alıyor ama v1/v4 telde varyant değil.
- **G2 (OSCORE düz metin 0; DTLS'te 20 istek tek el sıkışmada): TUTTU.**
  - OSCORE: 20/20 istekte dış kod POST (Observe'lüde FETCH), dış option yalnız OSCORE (+Observe). Uri-Path, Uri-Query ve option 71 dışarıda görünmüyor.
  - OSCORE yanıtları 2.04 + OSCORE option; korumasız yanıt 0.
  - DTLS: 2 ClientHello (ikincisi cookie'li), 1 HelloVerifyRequest, 1 ServerHello+ServerHelloDone, 1 ClientKeyExchange. 20 istek epoch 1 uygulama verisinde, yeniden el sıkışma yok. Oturum sonunda istemci close_notify alert'i gönderiyor, sunucu karşılık veriyor.
- **G3 (istek boyutu bayt hassasiyetinde ayarlanabilir mi): EVET.**
  - a'da dolgu 20→24 iken istek her kipte tam +1 B arttı: nosec 74→78, oscore 88→92, dtls 103→107.
  - Uri-Query uzatılmış-uzunluk rejiminde (13..268 B) doğrusal.

## aiocoap'tan farklar
aiocoap verisi iter 10 pcap'i `pcap_reject_*_p2_r1`, benign istemci 172.28.0.20.

| konu | aiocoap 0.4.17 | libcoap 4.3.5b |
|---|---|---|
| token uzunluğu | 2 B | 1 B (`coap_session_new_token`; 20 istekte hep 1) |
| Uri-Host | var, `3:11` ("coap-server"); OSCORE'da dış (class U) | yok |
| option sırası | numara sırası | numara sırası (aynı) |
| tip | CON | CON |
| OSCORE PIV / kid | bayrak 0x09, piv_len 1, PIV 00'dan, kid 01 | aynı |
| OSCORE dış kod | 0.02 POST, Observe'lüde 0.05 FETCH | aynı |
| OSCORE MID artışı | +1 | **+2** (NoSec'te +1) |
| DTLS ClientHello | 64 / 96 B kayıt (cookie'siz / cookie'li) | 234 / 266 B kayıt (OpenSSL çok sayıda suite ve uzantı öneriyor) |
| DTLS istemci 3. uçuşu | 3 datagram (CKE 76, CCS 56, Finished 95 B) | 1 datagram (CKE + CCS + Finished, 143 B) |
| oturum sonu | pcap'te alert yok | close_notify alert (istemci + sunucu, 73 B ×2) |
| Observe kaydı | bu spike'ta ölçülmedi | kapatılmıyor (sunucuda 5 ilişki kaldı) |
| tekrarlanan elective option (12) | gönderiliyor | gönderilemiyor (yukarıda) |

- **Boyut farkının kaynağı:** aynı dolguda libcoap isteği 13 B küçük. 1 B token farkı + 12 B Uri-Host option'ı (1 başlık + 11 değer). Örnek: aiocoap dolgu 32 → 99 B; libcoap dolgu 20 → 74 B; 74 + 12 + 13 = 99.
- Yanıt boyutu sunucuya bağlı. Aynı istek türüne libcoap token'ı 1 B olduğundan yanıt da aiocoap'tan 1 B küçük: nosec 4.02 92 B (aiocoap 93 B).

## Ölçülmeyen / açık
- libcoap token uzunluğunun uzun oturumda (256+ istek) büyüyüp büyümediği ölçülmedi.
- Gecikme ve zamanlama karşılaştırılmadı; spike tek oturum, istekler arası sabit 0,3 s.
- Yalnız tek tag ve tek TLS arka ucu (OpenSSL) denendi.
