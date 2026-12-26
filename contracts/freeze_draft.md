# Dondurma taslağı

> **DONDURULDU, 2026-12-26 12:50 (UTC+3).** Bu dosyada pilot sonuç yoktur. Kuralların kaynağı charter v0.13 ve `decisions.md` Karar 14.1–14.5.

## 1. Kod, imajlar ve liste

Aşağıdaki satırları koşucunun ön denetimi ve `confirm.py` okur. Biri bile tutmazsa koşu başlamaz.

```
commit=a065c0dc8b1be1ac82b48a0dacc09444bda0c351
coap-server=sha256:867c317f9908730f4d5e4d7276127cd4a306104a3a2746161912c1941bfa5428
capture=sha256:89868a8ad22bb839e94635b85199c4532338f573c3adcd679d125e686be3e926
iot-node=sha256:98c2fb248a4312e93d45fadac11fc6324de28829e95c64abb54df21d5035f723
pipeline=sha256:326be7d2c9a03d5abb4fdd46243fa4d1d23d446889012e44d3c756935390e9fa
confirmatory.txt=5ab1c041156ea32371fb6f4948a68f2e2b46b7dd2961bf63fec309f0e4d60c6c
```

- `commit`, koşulacak kodun commit'idir. Bu dosya kendi commit'inin özetini içeremediği için HEAD ondan **yalnız bu dosyada** ayrılabilir. Başka bir dosya commit edilirse ön denetim koşuyu durdurur ve `commit` satırının güncellenmesi gerekir.
- coap-server, capture ve iot-node, kapı 3'ün koştuğu imajların aynısıdır. pipeline imajı iter 14'te yeniden derlendi; öznitelik çıkaran `extract_features.py` değişmedi.
- İmajlar yeniden derlenirse özetleri değişir (bazı bağımlılıklar Dockerfile'da sürüme sabit değil). Koşu bitene kadar derleme yapılmaz. Dört imaj `docker save` ile arşivlendi: `testbed/image_archive/` (depoda değil).

| Arşiv | SHA-256 |
|---|---|
| `testbed-capture.tar` | `3a71be006345adcc9714c2fe4e930d9928fbef7cce5897389e34bade987c2a99` |
| `testbed-coap-server.tar` | `5869fb7ff21581dbf15241c950b99988683fcf0a68af03b811a1976c6cf1d7a0` |
| `testbed-iot-node.tar` | `5c03adedcddcb3eb909c5b4b44e54c6bc0ce12f02fb31d472bfd9c73aba84d9a` |
| `testbed-pipeline.tar` | `89626097e1b08055bc292a60104cc26402b8e635dd72954357464339ff83d5e7` |

Geri yükleme: `docker load -i testbed/image_archive/<dosya>`.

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

- `testbed/lists/confirmatory.txt`, **780 oturum**. Üreten betik `testbed/lists/make_confirmatory.py`; liste elle değiştirilmez.
- Özet LF satır sonuyla hesaplanır. Koşucu ve `confirm.py` CRLF'yi kendisi ayıklar.
- Dağılım: ana 360, dolgu (reject p3) 90, sabit yanıt (reject ve observe p1) 60, çapraz yığın (libcoap fuzzing ve reject) 180, sham 90.
- REP'ler r101'den başlar (30'lu hücreler r101–r130, 10'lular r101–r110). Pilotla ortak oturum adı ve ortak istek tohumu yok; `testbed/lists/check_confirmatory.py` denetler.
- Art arda iki oturum ne aynı kipte ne aynı sınıfta.
- Beklenen süre yaklaşık 31 saat (oturum başına ~142 s), disk yaklaşık 3,3 GB. Kesintisiz koşulması planlandı; kesilirse aynı komutla sürer.

## 4. Tohumlar

| Kullanım | Tohum |
|---|---|
| Liste sırası | SHA-256(`CONFIRMATORY-v2`), ilk 16 hex |
| Isınma planı | SHA-256(`ISINMA`), ilk 16 hex |
| İstemci istek dizisi | SHA-256(`ATTACK\|PROFILE\|REP\|rol`), ilk 16 hex; kip girmez |
| Blok deseni | SHA-256(`ATTACK\|PROFILE\|REP`), ilk bayt; kip girmez |
| Analiz (model, bölme, bootstrap) | 20261223 |

Token, MID ve anahtar üretimi tohumlanmaz.

## 5. Karar kuralları

Ana model RF, aynı düğüm (yalnız A2'nin pencereleri), 1 s pencere, bloğa bitişik pencereler dışarıda, REP'e göre gruplu bölme. Birim oturumdur: oturum başına AUROC, sonra ortalama. Farklar REP eşleştirmeli. Güven aralıkları oturum bootstrap'ı, 10000 yineleme, yüzdelik. Uygulayan betik: `pipeline/confirm.py`.

| Hipotez | Hücre, grup | SAĞLANDI koşulu |
|---|---|---|
| H1a | sınıf 2, A+M+B | NoSec−OSCORE %95 GA alt sınırı > 0 **ve** OSCORE−DTLS %90 GA ±0,05 içinde |
| H1b | sınıf 4, M+B | OSCORE−DTLS %95 GA alt sınırı > 0 **ve** NoSec−OSCORE %95 GA üst sınırı < 0,05 |
| H2 | sınıf 1, A+M+B | üç kipte %95 GA alt sınırı > 0,90 |
| H3 | sınıf 2, A+M+B | OSCORE ve DTLS'te %95 GA üst sınırı ≤ 0,55 |
| H4 | sınıf 2, A+M+B | OSCORE ve DTLS'te saf−denetimli %95 GA alt sınırı > 0 |
| H5 | sınıf 3, A | OSCORE ve DTLS'te dolgusuz (p2) alt sınır > 0,55 **ve** p2−p3 %95 GA alt sınırı > 0 |

- **ÇÜRÜTÜLDÜ** yalnız H3'te tanımlıdır: OSCORE ya da DTLS'te %95 GA alt sınırı > 0,55.
- Ne sağlanan ne çürütülen sonuç **KARARSIZ** yazılır; sayı ve aralık her durumda verilir.
- H3'ün yanında, karara girmeden, A_boyut+M+B (süre öznitelikleri çıkarılmış) ve sham verilir.
- "Saf" protokol: rastgele pencere bölmesi ve sayaç/kimlik öznitelikleri (S_) dahil.
- H1a, H1b, H4 ve H5'in sayısal kuralları pilot görüldükten **sonra**, doğrulayıcı koşudan **önce** yazıldı.

Diğer sabit ölçütler: permütasyon kontrolünün ortalaması 0,47–0,53 (200 yineleme); oturumun bitmiş sayılması için etiket bu koşuya ait, düşen paket 0, öznitelik satırı 180–200 (amplification) ya da 155–195 (diğerleri).

## 6. Başarısız oturum kuralı

1. Oturum yalnız teknik denetimden kalırsa yinelenir (Bölüm 5, son paragraf).
2. En çok 2 kez yinelenir, toplam 3 deneme. Sayaç yeniden başlatmada sıfırlanmaz.
3. Kalan denemenin bütün dosyaları `data/failed/<oturum>/tryN/` altında saklanır; nedeni `data/failed/kayit.tsv`'dedir ve raporlanır.
4. Kesinti (kullanıcı, elektrik, Docker'ın durması) deneme sayılmaz; `kesintiN/` olarak ayrıca kaydedilir.
5. Üç denemesi de kalan oturum eksik sayılır; eksik sayısı sonuçların en üstünde yazılır.
6. AUROC'a ya da başka bir sonuca bakarak oturum atılmaz, yinelenmez.

## 7. Pilot verinin ayrılması

`confirm.py` yalnız listedeki, `done` işaretli ve yukarıdaki commit'le koşulmuş oturumları okur. `evaluate.py` tabloları için `--list /lists/confirmatory.txt` verilir; verilmezse ve iki tür veri birlikteyse betik durur.

## 8. Komutlar

PowerShell'de, depo kökünde (`BILZ503`). Bilgisayar prize takılı kalmalı ve başlatılan pencere açık durmalı.

```powershell
# Başlat (durdurduktan sonra sürdürmek için de aynı komut)
& "C:\Program Files\Git\bin\sh.exe" testbed/run_matrix.sh testbed/lists/confirmatory.txt

# Durdur: o anki deneme bitince durur (ikinci bir pencereden)
New-Item testbed/data/STOP

# İlerleme (ikinci bir pencereden; hiçbir şeyi değiştirmez)
& "C:\Program Files\Git\bin\sh.exe" testbed/run_matrix.sh --durum testbed/lists/confirmatory.txt
```

Koşu sürerken imaj derlenmez, `testbed/` ve `pipeline/` altındaki dosyalar değiştirilmez, başka ağır iş çalıştırılmaz.

Bitince analiz (`testbed` klasöründe): `docker compose --profile analysis run --rm confirm`

## 9. Onay kaydı

- Hoca, 2026-12-26 (kullanıcı aracılığıyla): karar kuralları ve 0,55 sınırı, aynı düğüm karşılaştırması, 10 s'lik bloklu düzen onaylandı; 16-48 baytlık yanıt aralığı ve yaklaşık %10 Observe oranına itiraz yok.
- Geri kalan tasarım kararları (oturum sayısı, sham 30 REP, başarısız oturum kuralı) ekibin kararıdır.
- İterasyon 14 kodu 2026-12-26'da depodan doğrulandı.
