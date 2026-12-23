# Oturum sözleşmesi

Her oturum (bir pcap) aynı sabit zaman çizelgesiyle koşar. Sabitlerin tek yetkili kaynağı `testbed/common/session.sh` dosyasıdır. Bütün konteynerler (sunucu, yakalama, istemci, saldırgan, pipeline) bu dosyayı entrypoint olarak kullanır. Ortamdan farklı bir değer verilirse konteyner hata vererek kapanır.

## Sabit parametreler

| Parametre | Değer | Anlamı |
|---|---|---|
| `SESSION_DURATION_S` | 120 | Analiz edilen oturum süresi. Pencere ızgarası `[start_ts, start_ts + 120)` |
| `ATTACK_START_OFFSET_S` | 30 | A2'nin ele geçirildiği an (oturum başından itibaren) |
| `ATTACK_DURATION_S` | 90 | Saldırı süresi. Offset + süre = oturum süresi, yani A2 oturum sonuna kadar saldırır |
| `WINDOW_S` | 1.0 | Pencere genişliği (s) |
| `ATTACK_RATE_PER_S` | 150 | A2 amplifikasyon flood hızı (istek/sn). aiocoap MID uzayı sınırı nedeniyle sabit; bkz. decisions.md |

`start_ts`, yakalama konteyneri tcpdump'ı başlattıktan sonra `data/session_<SESSION_ID>.json` dosyasına yazılır. Yakalama `SESSION_DURATION_S + 5` saniye sürer ve oturumu bitirir. Izgaranın dışında kalan paketler analizde kullanılmaz.

## Hedef pencere sayısı

Izgara akış başına 120 pencereden oluşur. Satırlar, en az bir paket içeren (akış, pencere) çiftleridir:

| Kaynak | Faz | Beklenen satır | Etiket |
|---|---|---|---|
| benign istemci | 0–120 s | ~88 (simülasyon p1–p99: 81–95) | benign |
| A2 | benign faz 0–30 s | ~22 (18–25) | benign |
| A2 | saldırı 30–120 s | 90 (hız sabit tutulduğu için tam dolu) | attack |
| **Toplam** | | **~200 (190–210)** | ~110 benign / 90 attack |

Bu aralığın dışında kalan bir oturum incelenmeden veri setine alınmaz.

## Oturum metadata'sı

Değişken parametreler ayrı ortam değişkenleri olarak verilir. Hiçbir bileşen `SESSION_ID`'yi parçalayarak bilgi çıkarmaz.

| Değişken | Değerler | Varsayılan |
|---|---|---|
| `ATTACK` | `amplification` \| `fuzzing` \| `observe` | `amplification` |
| `MODE` | `nosec` \| `oscore` \| `dtls` | `nosec` |
| `COOKIE` | `MODE=nosec`/`oscore` iken boş; `MODE=dtls` iken `on` \| `off` (zorunlu) | boş |
| `PROFILE` | `p1` \| `p2` \| `p3` (anlamı henüz tanımlanmadı, şimdilik yalnızca metadata) | `p1` |
| `REP` | `r1` … `r5` | `r1` |

`session.sh` bunlardan aşağıdakileri **tek bir yerde** türetir:

- `MODE_TAG` = `nosec` | `oscore` | `dtls-cookie-on` | `dtls-cookie-off`
- `SESSION_ID` = `<ATTACK>_<MODE_TAG>_<PROFILE>_<REP>`
- `SERVER_PORT` = 5683 (nosec, oscore) | 5684 (dtls), `COAP_SCHEME` = `coap` | `coaps`
- `PCAP_FILE`, `LABELS_FILE`, `SESSION_FILE`, `FEATURES_FILE` (`/data/...`)

`ATTACK` oturum kimliğinin ilk alanıdır, çünkü aynı `mod+profil+rep`'te iki farklı saldırı (amplifikasyon ve fuzzing) ayrı dosyalara yazılmalı — leave-one-attack-out değerlendirmesi için gerekli. `labels_*.json`'daki `attack_class` alanı `ATTACK` ile tutarlı olmak zorundadır.

`SERVER_PORT` pipeline'da yalnızca yön/rol ayrımında kullanılır, özniteliklere girmez.
