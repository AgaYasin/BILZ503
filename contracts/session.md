# Oturum sözleşmesi

Her oturum (bir pcap) aynı sabit süre ve pencereyle koşar; saldırı başlangıcı oturum metadata'sından deterministik türetilir. Sabitlerin tek yetkili kaynağı `testbed/common/session.sh` dosyasıdır. Bütün konteynerler (sunucu, yakalama, istemci, saldırgan, pipeline) bu dosyayı entrypoint olarak kullanır. Ortamdan farklı bir değer verilirse konteyner hata vererek kapanır.

## Sabit parametreler

| Parametre | Değer | Anlamı |
|---|---|---|
| `SESSION_DURATION_S` | 120 | Analiz edilen oturum süresi. Pencere ızgarası `[start_ts, start_ts + 120)` |
| `ATTACK_START_OFFSET_S` | **türetilir: 30..60** | A2'nin ele geçirildiği an (oturum başından itibaren). `30 + (SHA-256("ATTACK\|PROFILE\|REP")'nin ilk 8 hex hanesi mod 31)`. MODE hash'e girmez: aynı tekrar üç kipte aynı zaman çizelgesini paylaşır (eşleştirilmiş karşılaştırma, RQ1). Yalnız `session.sh` hesaplar; ortamdan farklı değer verilirse hata. Değer `session_*.json` ve `labels_*.json`'a (`attack_start_offset_s`) yazılır |
| `ATTACK_DURATION_S` | 60 | Saldırı süresi. Saldırı bitince A2 oturum sonuna kadar benign fazına döner; bu pencereler benign'dir |
| `WINDOW_S` | 1.0 | Pencere genişliği (s) |
| `ATTACK_RATE_PER_S` | 150 | A2 amplifikasyon flood hızı (istek/sn). aiocoap MID uzayı sınırı nedeniyle sabit; bkz. decisions.md |

`start_ts`, yakalama konteyneri tcpdump'ı başlattıktan sonra `data/session_<SESSION_ID>.json` dosyasına yazılır. Yakalama `SESSION_DURATION_S + 5` saniye sürer ve oturumu bitirir. Izgaranın dışında kalan paketler analizde kullanılmaz.

## Hedef pencere sayısı

Izgara akış başına 120 pencereden oluşur. Satırlar, en az bir paket içeren (akış, pencere) çiftleridir:

| Kaynak | Faz | Beklenen satır | Etiket |
|---|---|---|---|
| benign istemci | 0–120 s | ~88 (iter 8 gözlenen: 81–93) | benign |
| A2 | benign fazlar (saldırı öncesi + sonrası, toplam 60 s) | ~44 (gözlenen: 38–49) | benign |
| A2 | saldırı (60 s) | amplification: 60 (tam dolu); fuzzing/reject/observe: ~45 (gözlenen: 40–47) | attack |
| **Toplam** | | **amplification ~190 (189–195); diğerleri ~175 (162–185)** | ~132 benign / 40–60 attack |

Gözlenen aralıklar iterasyon 8'in 18 oturumundan (decisions.md).

Bu aralığın dışında kalan bir oturum incelenmeden veri setine alınmaz.

## Oturum metadata'sı

Değişken parametreler ayrı ortam değişkenleri olarak verilir. Hiçbir bileşen `SESSION_ID`'yi parçalayarak bilgi çıkarmaz.

| Değişken | Değerler | Varsayılan |
|---|---|---|
| `ATTACK` | `amplification` \| `fuzzing` \| `reject` \| `observe` \| `sham` (sahte saldırı, negatif kontrol) | `amplification` |
| `MODE` | `nosec` \| `oscore` \| `dtls` | `nosec` |
| `COOKIE` | `MODE=nosec`/`oscore` iken boş; `MODE=dtls` iken `on` \| `off` (zorunlu) | boş |
| `PROFILE` | `p1` \| `p2` \| `p3`: benign /time yanıt payload'ı (aşağıda) | `p1` |
| `REP` | `r1` … `r40` pilot; `r90` … `r99` deneme (matris dışı); `r101` … `r130` doğrulayıcı koşu (iter 14.1: ad ve tohum pilotla ayrık) | `r1` |

**PROFILE** (sunucu uygular; yanıt boyutu isteğin türüne veya gönderene BAKMAZ):
- `p1`: /time payload'ı sabit 26 B (ISO zaman damgası). Duyarlılık koşulu.
- `p2`: /time payload'ı her yanıtta U(16;48) B, içerik rastgele yazdırılabilir ASCII. **Ana profil.**
- `p3`: p2 + yanıt dolgusu: /time 2.05 ve 4.02 payload'ı sunucuda 48 B'ye boşluk karakteriyle tamamlanır (ek option yok; OSCORE/DTLS şifrelemesinden önce). /large dolgulanmaz. Observe'süz 2.05 ve 4.02 yanıtları kip içinde ağda aynı boydadır.

**İstemci tohumları (makale 3.8):** `session.sh` `CLIENT_SEED_BENIGN` / `CLIENT_SEED_A2` = SHA-256("ATTACK|PROFILE|REP|rol")'ün ilk 16 hex hanesi. MODE girmez (aynı REP'te istek dizisi üç kipte aynı); roller farklı tohum alır. Yalnız uygulamanın kendi üreteci (`coap_common.RNG`: istek boyutu, Observe kararı, aralıklar, fuzz) tohumlanır; token, MID ve anahtar üretimine dokunulmaz.

**Session JSON ek alanları:** `client_seed_benign`, `client_seed_a2`, `git_commit`, `image_ids` (oturum başında; `run_matrix.sh` doldurur, yoksa `unknown`) ve `tcpdump_dropped` (oturum sonunda eklenir).

**Isınma (iter 13.2):** oturum saati başlamadan iki düğüm de 4 x 1000 istek gönderir (normal, fuzzing, reject, Observe; sabit plan, `coap_common.warmup_plan`); t<0, analize girmez.

**Toplu koşucu:** `testbed/run_matrix.sh liste.txt` (satır: `ATTACK MODE COOKIE PROFILE REP`, boş COOKIE için `-`). Biten oturumu atlar (`data/done_<id>.ok`), kesilince aynı komutla kaldığı yerden sürer. Teknik denetimden kalanı en çok 2 kez yineler (toplam 3 deneme; sayaç yeniden başlatmada sıfırlanmaz); kalan denemenin dosyaları `data/failed/<id>/tryN/`, kesintininkiler `kesintiN/` altında, nedenleri `data/failed/kayit.tsv`'de (iter 14.2). `data/STOP` dosyası o anki deneme bitince durdurur. "Bitti" = etiket bu koşuya ait + `tcpdump_dropped == 0` + çıkarılan satır sayısı aralıkta (amplification 180–200, diğerleri 155–195).

**Meşru Observe:** benign isteklerin (benign istemci ve A2 benign fazları, aynı kod) ve sınıf 2/3 saldırı isteklerinin %10'u Observe=0 taşır; sınıf 4 (observe) %100. Sunucu bildirim göndermez.

`session.sh` bunlardan aşağıdakileri **tek bir yerde** türetir:

- `MODE_TAG` = `nosec` | `oscore` | `dtls-cookie-on` | `dtls-cookie-off`
- `SESSION_ID` = `<ATTACK>_<MODE_TAG>_<PROFILE>_<REP>`
- `SERVER_PORT` = 5683 (nosec, oscore) | 5684 (dtls), `COAP_SCHEME` = `coap` | `coaps`
- `PCAP_FILE`, `LABELS_FILE`, `SESSION_FILE`, `FEATURES_FILE` (`/data/...`)

`ATTACK` oturum kimliğinin ilk alanıdır, çünkü aynı `mod+profil+rep`'te iki farklı saldırı (amplifikasyon ve fuzzing) ayrı dosyalara yazılmalı — leave-one-attack-out değerlendirmesi için gerekli. `labels_*.json`'daki `attack_class` alanı `ATTACK` ile tutarlı olmak zorundadır.

`SERVER_PORT` pipeline'da yalnızca yön/rol ayrımında kullanılır, özniteliklere girmez.
