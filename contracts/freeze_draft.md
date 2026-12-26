# Dondurma taslağı

> **TASLAK, onaylanmadı.** Hoca onayı (H3 metni dahil) olmadan doğrulayıcı koşu başlamaz. Buradaki pilot sayılar bulgu değildir. Bu dosya yeni eşik koymaz; eşikler `decisions.md` ve charter v0.12'den alınmıştır.

## 1. Kod ve imajlar

| Öğe | Değer |
|---|---|
| Test yatağı kodu (kapı 3 ve prova bununla koştu) | `6531207a5c4c`, dal `feat/response-time` |
| Dondurma commit'i | onay anında yazılacak |
| coap-server | `sha256:867c317f9908730f4d5e4d7276127cd4a306104a3a2746161912c1941bfa5428` |
| capture | `sha256:89868a8ad22bb839e94635b85199c4532338f573c3adcd679d125e686be3e926` |
| iot-node | `sha256:98c2fb248a4312e93d45fadac11fc6324de28829e95c64abb54df21d5035f723` |
| pipeline (kapı 3 ve prova) | `sha256:c257d70d7a2417b15233639dc6b9dbf7db7d9dc5d73e2f087d1246e8cac1ee48` |
| pipeline (güncel) | `sha256:06b33efb9fc3a63aff022dc670fe7072b3b364e32937e0bb8516019c66e56fd6` |

İki pipeline imajı arasında yalnız `evaluate.py` değişti (profil karşılaştırması, `done` süzgeci). Öznitelik çıkaran `extract_features.py` aynı.

İmajlar yeniden derlenirse özetleri değişir. Bazı bağımlılıklar Dockerfile'da sürüme sabitlenmemiş (temel imaj etiketleri, `cbor2`, `cryptography`, `filelock`, `ge25519`, `lakers-python`, `tcpdump`). Bu yüzden koşudan önce dört imaj `docker save` ile arşivlenmeli ve koşu bitene kadar derleme yapılmamalı.

## 2. Sürümler

| Bileşen | Sürüm |
|---|---|
| Sunucu | Californium / Scandium / cf-oscore 3.14.0, Temurin JRE 17.0.21.1+2 |
| Düğüm (aiocoap) | Python 3.12.16, aiocoap 0.4.17, DTLSSocket 0.2.3, cbor2 6.3.0, cryptography 51.0.1, filelock 4.7.0, ge25519 2.0.0, lakers-python 0.6.2 |
| Düğüm (libcoap) | libcoap 4.3.5b (`851533c3cf63d16984d370ce39d586ecb3694971`), OpenSSL 3.0.22 (statik) |
| Yakalama | Alpine 3.20.10, tcpdump 4.99.4, libpcap 1.10.4 |
| Analiz | Python 3.12.16, numpy 2.5.5, pandas 3.1.2, scikit-learn 1.10.0, scipy 1.18.1, joblib 1.6.0, scapy 2.8.0, aiocoap 0.4.17 |
| Ortam | Docker 29.9.3, çekirdek 6.18.58.1 (WSL2), Windows 11 Pro 26300 |

## 3. Oturum listesi

- `testbed/lists/confirmatory.txt`, 720 oturum. SHA-256: `da24d3f55ef9011a35f4972c9f8e8d02fac9262ff0c1c470b4cd056a275b0da7`
- Üreten betik: `testbed/lists/make_confirmatory.py`. Liste elle değiştirilmez.
- Özet LF satır sonuyla hesaplandı. Windows'ta CRLF'ye çevrilen kopyanın özeti farklı çıkar; depodaki içerik `git show HEAD:testbed/lists/confirmatory.txt | sha256sum` ile denetlenir.
- Dağılım: ana 360, dolgu (reject p3) 90, sabit yanıt (reject ve observe p1) 60, çapraz yığın (libcoap fuzzing ve reject) 180, sham 30.
- Art arda iki oturum ne aynı kipte ne aynı sınıfta.
- Beklenen süre 28,3 saat (ölçülen ortalama 140–144 s/oturum), disk 3,2 GB.

## 4. Tohumlar

| Kullanım | Tohum |
|---|---|
| Liste sırası | SHA-256(`CONFIRMATORY-v1`), ilk 16 hex |
| Isınma planı | SHA-256(`ISINMA`), ilk 16 hex |
| İstemci istek dizisi | SHA-256(`ATTACK\|PROFILE\|REP\|rol`), ilk 16 hex; kip girmez |
| Blok deseni | SHA-256(`ATTACK\|PROFILE\|REP`), ilk bayt; kip girmez |
| Analiz (model, bootstrap, permütasyon) | 20261223 |

Token, MID ve anahtar üretimi tohumlanmaz.

## 5. Geçerli eşikler ve ölçütler

| Ölçüt | Değer | Kaynak |
|---|---|---|
| H3 | AUROC'un %95 GA üst sınırı ≤ 0,55 | charter v0.12, Karar 10a (3). **H3 metni açık, hocayla karara bağlanacak** |
| H2 | AUROC > 0,90 | charter v0.12 |
| Kapı (sham) | A ve A+M+B, üç kipte oturum ortalaması 0,44–0,56 | Karar 12.2 ve 13.3 |
| Permütasyon kontrolü | ortalama 0,47–0,53, 200 yineleme | Karar 10a (4) |
| Tekrar sayısı | hücre başına 30; kestirilen oturum kayması ≥ 0,2 pencere sd ise 40 | charter v0.12. Liste 30 ile üretildi |
| Oturumun bitmiş sayılması | etiket bu koşuya ait, düşen paket 0, öznitelik satırı 180–200 (amplification) ya da 155–195 (diğerleri) | Karar 10b (5), `run_matrix.sh` |

Ana ölçüm: aynı düğüm, RF, 1 s pencere, REP'e göre gruplu bölme, oturum başına AUROC'un ortalaması, oturum bootstrap'ı (1000).

## 6. Başarısız oturum kuralı (öneri)

1. Oturum yalnız teknik denetimden kalırsa yinelenir (Bölüm 5, son satır).
2. En çok 2 kez yinelenir.
3. Bütün denemeler, başarısızlık nedeniyle birlikte kaydedilir ve raporlanır.
4. AUROC'a ya da başka bir sonuca bakarak oturum atılmaz, yinelenmez.

**Koşucu bu kurala henüz tam uymuyor:**

- `run_matrix.sh` bir koşuda oturumu 1 kez yineliyor (toplam 2 deneme). Liste yeniden başlatılırsa sayaç sıfırlanıyor.
- Her denemenin log'u kalıyor ama yeni deneme eski pcap'in üzerine yazıyor.

Kural onaylanırsa koşucu buna göre değiştirilmeli ve kısa bir denemeyle sınanmalı.

## 7. Kesinti

720 oturum birkaç geceye bölünebilir; aynı liste yeniden başlatılınca biten oturumlar atlanır. Kesinti denemesi (Karar 13.4) tuttu: yarım oturum bitmiş sayılmadı, baştan koşuldu, eski pcap analize girmedi. Her gece başında commit ve imaj özetlerinin değişmediği denetlenmeli.

## 8. Onaydan önce karar bekleyenler

- H3'ün metni ve yanıt süresi farkının nasıl ele alınacağı.
- Observe'un kalan ~0,1 ms farkı ve DTLS'te sınıf 4 öngörüsü (H1b).
- Başarısız oturum kuralı (Bölüm 6).
- Tekrar sayısının 30 mu 40 mı olacağı; charter'daki kayma hesabı bu taslakta yapılmadı.
