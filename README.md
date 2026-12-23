# CoAP Trafiğinde Şifreleme ve Saldırı Tespiti

Bu repo, CoAP (IoT cihazlarının kullandığı hafif bir haberleşme protokolü) trafiğinde saldırı tespitinin şifreleme arttıkça ne kadar zorlaştığını ölçen çalışmanın test yatağını, saldırı araçlarını ve analiz hattını içerir. Aynı saldırılar üç güvenlik modunda üretilir: **NoSec** (şifresiz), **OSCORE** (mesaj düzeyinde şifreleme) ve **DTLS** (kanal düzeyinde şifreleme).

Şu anki durum: **dikey dilim çalışıyor.** Yani tek bir saldırı türüyle (amplifikasyon), tek bir modda (NoSec), uçtan uca bütün hat ayakta: trafik üretimi → saldırı → paket yakalama → etiketleme → öznitelik çıkarma → model → F1 skoru.

Bu README, repoyu ilk kez klonlayan ve Docker'ı daha önce kullanmamış birinin de her şeyi kendi bilgisayarında çalıştırabilmesi için yazıldı. **Adımları sırayla izleyin, bir adımın "beklenen çıktısını" görmeden bir sonrakine geçmeyin.**

---

## İçindekiler

1. [Ne yapacağız? (Kısa özet)](#1-ne-yapacağız-kısa-özet)
2. [Gerekenler](#2-gerekenler)
3. [Kurulum kontrolü](#3-kurulum-kontrolü)
4. [Repoyu klonlama](#4-repoyu-klonlama)
5. [Test yatağını çalıştırma](#5-test-yatağını-çalıştırma)
6. [Analiz hattını çalıştırma](#6-analiz-hattını-çalıştırma)
7. [Sonuçları okuma](#7-sonuçları-okuma)
8. [Sorun giderme](#8-sorun-giderme)
9. [Repo yapısı](#9-repo-yapısı)
10. [Ekip kuralları](#10-ekip-kuralları)

---

## 1. Ne yapacağız? (Kısa özet)

Bilgisayarınızın içinde, Docker ile küçük bir sanal ağ kuracağız. Bu ağda dört "kutu" (konteyner) var:

| Konteyner | Görevi |
|---|---|
| `coap-server` | CoAP sunucusu. Bir IoT cihazını temsil eder. |
| `benign-client` | Normal (zararsız) trafik üreten bir sensör. Saniyede bir sunucudan veri ister. |
| `attacker` | 45 saniye boyunca amplifikasyon saldırısı yapar, sonra kendi etiket dosyasını yazar. |
| `capture` | Sunucuya giren ve çıkan bütün paketleri bir `.pcap` dosyasına kaydeder. |

Saldırı bittikten sonra ayrı bir konteyner (`pipeline`) bu kayıtları okur, saldırı paketlerini ve normal paketleri ayırır, makine öğrenmesi modeli eğitir ve bir başarı skoru (F1) basar.

İki kavram işinize yarayacak:
- **İmaj:** Bir kalıp. Örneğin "içinde Python kurulu küçük bir Linux".
- **Konteyner:** O kalıptan çalışan canlı bir kopya.
- **Docker Compose:** Birden çok konteyneri tek bir dosyadan (`docker-compose.yml`) birlikte başlatan araç.

---

## 2. Gerekenler

| Araç | Neden | Nereden |
|---|---|---|
| **Git** | Repoyu indirmek ve değişiklik göndermek için | https://git-scm.com/downloads |
| **Docker Desktop** (Windows/macOS) veya **Docker Engine** (Linux) | Bütün test yatağı konteynerlerde çalışır | https://www.docker.com/products/docker-desktop |
| **Bir metin editörü** | Dosyaları düzenlemek için. VS Code önerilir. | https://code.visualstudio.com |

**Bilgisayarınıza Python, tcpdump, Wireshark veya başka bir şey kurmanıza gerek yok.** Hepsi konteynerlerin içinde.

Disk: yaklaşık 2 GB boş alan (imajlar + veri). RAM: 8 GB yeterli.

### Hangi terminali kullanacağım?

Docker'ın ayrı bir terminali yoktur. Normal komut satırını kullanırsınız:

| İşletim sistemi | Terminal |
|---|---|
| Windows | **PowerShell** (önerilir) veya CMD. Başlat menüsünde "PowerShell" yazın. |
| macOS | **Terminal** uygulaması |
| Linux | Herhangi bir terminal |

Bu README'deki komutlar her üç sistemde aynıdır. Farklı olduğu yerde ikisi de yazılmıştır.

---

## 3. Kurulum kontrolü

Kurulumu yaptıktan sonra aşağıdaki dört komutu **sırayla** çalıştırın. Her birinin beklenen çıktısını görmeden sonrakine geçmeyin.

> **Windows ve macOS kullanıcıları:** Docker komutlarından önce **Docker Desktop uygulamasını açın** ve sol alttaki durumun "Engine running" (yeşil) olmasını bekleyin. Uygulamanın penceresini kapatabilirsiniz, arka planda çalışması yeterli. Bilgisayarı her yeniden başlattığınızda bunu tekrar kontrol edin.

### 3.1 Git

```
git --version
```

✅ **Beklenen:** `git version 2.x.x` gibi bir satır.
❌ **Hata alırsanız:** `git` tanınmıyorsa Git kurulu değildir veya terminali kurulumdan önce açmışsınızdır. Terminali kapatıp açın, olmazsa Git'i yeniden kurun.

### 3.2 Docker

```
docker --version
```

✅ **Beklenen:** `Docker version 2x.x.x, build ...`

### 3.3 Docker Compose

```
docker compose version
```

✅ **Beklenen:** `Docker Compose version v2.x.x`

> Dikkat: `docker compose` (arada boşluk) yazın. Eski sürümlerdeki `docker-compose` (tireli) komutunu kullanmıyoruz.

### 3.4 Docker gerçekten çalışıyor mu?

```
docker run hello-world
```

✅ **Beklenen:** Birkaç satır indirme mesajından sonra şu satır:

```
Hello from Docker!
This message shows that your installation appears to be working correctly.
```

❌ **`Cannot connect to the Docker daemon` veya `error during connect` alırsanız:** Docker Desktop kapalıdır. Açın, "Engine running" olmasını bekleyin, komutu tekrar çalıştırın.

**Dört komut da beklenen çıktıyı verdiyse kurulum tamam. Devam edin.**

---

## 4. Repoyu klonlama

Repoyu nereye indirmek istiyorsanız o klasöre gidin (örneğin Belgeler), sonra:

```
git clone https://github.com/AgaYasin/BILZ503.git
cd BILZ503
```

`<REPO-URL>` yerine GitHub'daki yeşil **Code** butonundan kopyaladığınız adresi yazın.

✅ **Beklenen:** `Cloning into '...'` ve ardından `done.` satırları.

Klasörün içeriğini kontrol edin:

```
# Windows (PowerShell)
dir

# macOS / Linux
ls
```

✅ **Beklenen:** En az şu klasörler görünmeli: `contracts`, `pipeline`, `testbed`.

---

## 5. Test yatağını çalıştırma

> **📁 Bu bölümdeki BÜTÜN komutlar `testbed` klasörünün içinde çalıştırılır.**
> Yanlış klasörde çalıştırırsanız `no configuration file provided: not found` hatası alırsınız.

```
cd testbed
```

### 5.1 Ayar dosyasını doğrulama

Bu komut hiçbir şey başlatmaz, yalnızca `docker-compose.yml` dosyasında yazım hatası olup olmadığını kontrol eder.

```
docker compose config
```

✅ **Beklenen:** Ekrana uzun bir YAML metni (dosyanın birleştirilmiş hali) dökülür, hata yoktur.
❌ **`yaml:` veya `mapping` içeren bir hata alırsanız:** `docker-compose.yml` dosyasında girinti hatası vardır. Bkz. [Sorun giderme](#8-sorun-giderme).

### 5.2 `data` klasörünü kontrol edin

Kayıtlar `testbed/data/` klasörüne yazılır. Klasör repoda boş olarak gelir (içinde yalnızca `.gitkeep` vardır).

```
# Windows (PowerShell)
dir data

# macOS / Linux
ls -a data
```

✅ **Beklenen:** Hata yok, klasör var (içinde `.gitkeep` olabilir).
❌ **Klasör yoksa:** `mkdir data` ile oluşturun. Bu klasör olmadan paket kaydı yapılamaz.

### 5.2.1 DTLS PSK (yalnızca DTLS modları için, bir kez)

DTLS modlarında sunucu ile istemci ortak bir gizli anahtar (PSK) kullanır. Bu anahtar **repoda yoktur** (repo herkese açık). Herkes kendi bilgisayarında rastgele bir tane üretir; dosya `testbed/secrets/dtls_psk` olarak yazılır ve `.gitignore` sayesinde commit'e girmez. Konteynerler bu dosyayı Docker secret olarak `/run/secrets/dtls_psk` yolundan okur.

Komut Windows, macOS ve Linux'ta aynıdır:

```
docker run --rm -v "${PWD}/secrets:/s" alpine:3.20 sh -c 'head -c 16 /dev/urandom | od -An -tx1 | tr -d " \n" > /s/dtls_psk'
```

✅ **Beklenen:** `secrets/dtls_psk` dosyası oluşur, içinde 32 karakterlik onaltılık bir metin vardır (16 baytlık anahtar; aiocoap'ın DTLS kütüphanesi daha uzununu kabul etmez). `git status` bu dosyayı **göstermemelidir**.
❌ **DTLS konteyneri `PSK dosyasi yok` diyerek kapanıyorsa:** Bu adım atlanmıştır.

### 5.2.2 OSCORE master secret (yalnızca OSCORE modu için, bir kez)

OSCORE modunda sunucu ile istemciler ortak bir master secret'tan anahtar türetir (AES-128-CCM-8, HKDF-SHA-256). PSK gibi bu da **repoda yoktur**; `testbed/secrets/oscore_master_secret` olarak yazılır, `.gitignore`'da, konteynerler `/run/secrets/oscore_master_secret` yolundan okur.

```
docker run --rm -v "${PWD}/secrets:/s" alpine:3.20 sh -c 'head -c 16 /dev/urandom | od -An -tx1 | tr -d " \n" > /s/oscore_master_secret'
```

✅ **Beklenen:** `secrets/oscore_master_secret` oluşur (32 hex karakter = 16 bayt). `git status` **göstermemelidir**.
❌ **OSCORE konteyneri `OSCORE secret yok` / `OSCORE context kurulamadi` diyorsa:** Bu adım atlanmıştır.

### 5.3 Bir oturum çalıştırma

Her çalıştırma **bir oturum** üretir: bir saldırı sınıfı × bir güvenlik modunda, sabit bir zaman çizelgesiyle (120 sn) tek bir pcap. Oturum ortam değişkenleriyle seçilir; dosya adları bunlardan otomatik türetilir (bkz. [contracts/session.md](contracts/session.md)). Elle dosya adı yazmayın.

Saldırı sınıfı `ATTACK` ile seçilir:
- `amplification` (varsayılan): hacimsel flood. Sinyal paket/bayt hacminde (A-öznitelikleri).
- `fuzzing`: benign hızında, option yapısı bozuk CoAP istekleri. Sinyal option yapısında (B-öznitelikleri); yalnızca şifresiz modda (NoSec) görünür.

Oturumu **yakalama konteyneri yönetir**: 120 saniye dolunca kendisi çıkar, `--exit-code-from capture` sayesinde diğer konteynerler de durur.

**NoSec oturumu (şifresiz):**

```
# macOS / Linux
docker compose up --build --abort-on-container-exit --exit-code-from capture

# Windows (PowerShell)
docker compose up --build --abort-on-container-exit --exit-code-from capture
```

**DTLS oturumu (şifreli kanal, PSK):** önce [5.2.1](#521-dtls-psk-yalnızca-dtls-modları-için-bir-kez)'deki PSK adımını yapın, sonra:

```
# macOS / Linux
MODE=dtls COOKIE=on docker compose up --build --abort-on-container-exit --exit-code-from capture

# Windows (PowerShell)
$env:MODE="dtls"; $env:COOKIE="on"; docker compose up --build --abort-on-container-exit --exit-code-from capture
```

**OSCORE oturumu (mesaj düzeyi şifreleme, düz CoAP/UDP 5683):** önce [5.2.2](#522-oscore-master-secret-yalnızca-oscore-modu-için-bir-kez)'deki secret adımını yapın, sonra `MODE=oscore` (COOKIE **verilmez**):

```
# macOS / Linux
MODE=oscore docker compose up --build --abort-on-container-exit --exit-code-from capture
# Windows (PowerShell): $env:MODE="oscore"
```

**Fuzzing oturumu:** komutun başına `ATTACK=fuzzing` ekleyin, örn:

```
# macOS / Linux
ATTACK=fuzzing docker compose up --build --abort-on-container-exit --exit-code-from capture
ATTACK=fuzzing MODE=dtls COOKIE=on docker compose up --build --abort-on-container-exit --exit-code-from capture

# Windows (PowerShell)
$env:ATTACK="fuzzing"; docker compose up --build --abort-on-container-exit --exit-code-from capture
```

> PowerShell'de değişkenler oturum boyunca kalır. Varsayılana dönmek için yeni bir terminal açın ya da `Remove-Item Env:ATTACK,Env:MODE,Env:COOKIE` çalıştırın.

`COOKIE` yalnızca `MODE=dtls` ile verilir: `on` (HelloVerifyRequest açık) veya `off` (kapalı). `MODE=nosec` iken `COOKIE` verilmemeli; verirseniz oturum **hata vererek kapanır** (bu kasıtlı: tutarsız metadata'yı en baştan engeller). Analizi oturumla **aynı** `ATTACK`/`MODE`/`COOKIE` ile çalıştırın; pipeline hangi pcap'i okuyacağını bu değişkenlerden bulur.

**Ne kadar sürer?** İlk çalıştırma imaj kurulumuyla 3-8 dakika (Java sunucu ve tinydtls derlenir). Sonraki çalıştırmalarda oturumun kendisi **yaklaşık 2 dakika** (120 sn + kurulum/kapanış).

**Bu terminal artık meşgul.** Logları canlı gösterir, kapatmayın.

✅ **Beklenen loglar (NoSec için, bu sırayla):**

```
coap-server    | CoAP sunucusu hazir (Californium, NoSec, 5683/udp)
capture        | Oturum basladi: nosec_p1_r1 (port 5683, 120 sn)
benign-client  | Benign istemci basladi, mod=nosec, hedef: coap://coap-server/time
attacker-a2    | A2 benign faz: mac=..., 30 sn normal trafik
...  (30 saniye normal trafik)
attacker-a2    | A2 ele gecirildi: /large?n=1024 amplifikasyonu, 90 sn, ~150/sn, eszamanli=8
attacker-a2    | A2 saldiri bitti, etiket yazildi: labels_nosec_p1_r1.json
capture        | Oturum bitti: /data/pcap_nosec_p1_r1.pcap, /data/labels_nosec_p1_r1.json
capture exited with code 0
```

DTLS'te ilk satır `(Californium, DTLS PSK, 5684/udp, cookie=on)` olur; saldırgan `[A2 benign]` satırlarını `coaps://` üzerinden üretir.

**Nasıl anlarım ki her şey yolunda?**

| Gördüğünüz | Anlamı | Ne yapın |
|---|---|---|
| `Oturum basladi` + benign-client satırları akıyor | Sunucu, yakalama ve istemci konuşuyor | Beklemeye devam |
| `A2 ele gecirildi` geldi | Saldırı fazı başladı | ~90 saniye bekleyin |
| `Oturum bitti` + `capture exited with code 0` | **Kayıt tamamlandı** | 5.5'e geçin |
| `OTURUM HATASI: ...` ile hemen kapandı | Mod/metadata tutarsız (örn. NoSec + COOKIE) | Komuttaki değişkenleri düzeltin |
| `PSK dosyasi yok` | DTLS için PSK üretilmemiş | [5.2.1](#521-dtls-psk-yalnızca-dtls-modları-için-bir-kez)'i yapın |

### 5.4 Test yatağını durdurma

`--abort-on-container-exit` ile oturum **kendiliğinden durur**; genelde elle bir şey yapmanız gerekmez. Konteyner kalıntılarını temizlemek için (ikinci bir terminalde ya da `Ctrl + C`'den sonra):

```
docker compose down
```

✅ **Beklenen:** Her konteyner için `Removed` satırları ve `Network testbed_iot_net Removed`.

### 5.5 Kayıtları kontrol etme

```
# Windows (PowerShell)
dir data

# macOS / Linux
ls -lh data
```

✅ **Beklenen:** O oturuma ait üç yeni dosya (NoSec için; DTLS'te `nosec` yerine `dtls-cookie-on`):

| Dosya | İçeriği | Beklenen boyut |
|---|---|---|
| `pcap_nosec_p1_r1.pcap` | Yakalanan bütün paketler | Onlarca MB |
| `labels_nosec_p1_r1.json` | Saldırının zaman aralığı ve kaynağı (tehdit modeli A2) | 1 KB'tan küçük |
| `session_nosec_p1_r1.json` | Oturumun zaman çizelgesi (yakalama yazar) | 1 KB'tan küçük |

❌ **pcap dosyası yoksa veya boyutu 0 ise:** Bkz. [Sorun giderme](#8-sorun-giderme).

Etiket dosyasındaki `start_ts`/`end_ts`, saldırının gerçek başlangıç ve bitişidir. Etiketleme artık MAC'e göre değil, **bu zaman aralığına** göre yapılır: saldırı aralığına düşen A2 trafiği "attack", gerisi "benign" (A2'nin ilk 30 saniyelik normal trafiği dahil).

**Üç dosya da varsa test yatağı tamam. Analize geçin.**

---

## 6. Analiz hattını çalıştırma

> **📁 Bu komut da `testbed` klasörünün içinde çalıştırılır.**

Pipeline, oturumla **aynı metadata** ile çağrılır (hangi pcap'i okuyacağını böyle bulur). NoSec oturumunu analiz etmek için:

```
docker compose --profile analysis run --rm pipeline
```

DTLS oturumu için (oturumu hangi değişkenlerle başlattıysanız aynısı):

```
# macOS / Linux
MODE=dtls COOKIE=on docker compose --profile analysis run --rm pipeline
# Windows (PowerShell): $env:MODE/$env:COOKIE hâlâ ayarlıysa düz komut yeter
```

Bu komut ne yapar?
- `pipeline` konteynerini kurar ve çalıştırır (`--profile analysis`: normal `up` ile başlamaz, yalnızca böyle elle çağrılınca çalışır).
- Oturumun `session_*.json` zaman çizelgesini ve `labels_*.json` etiketini okur, sonra pcap'i.
- Trafiği 1 saniyelik pencerelere böler, her pencere için `A_` öznitelikleri hesaplar.
- Her pencereyi **zaman aralığına** göre etiketler: A2 kaynağının saldırı aralığına düşen trafiğini içeren pencere `attack`, gerisi `benign`.
- Bir Random Forest modeli eğitir ve sonucu basar. `--rm`: iş bitince konteyneri siler.

**Ne kadar sürer?** İlk sefer kurulumla birlikte 1-2 dakika.

✅ **Beklenen çıktı (sayılar sizde biraz farklı olacak):**

```
nosec_p1_r1: 120892 paket oturum icinde, 6 paket izgara disinda (atlandi)
192 pencere olustu (izgara: akis basina 120 pencere)
CSV yazildi: /data/features_nosec_p1_r1.csv
label   attack  benign
source
A2          90      24
benign       0      78

Macro-F1: 1.0 (tek oturum, bulgu degil)
```

`source` satırları yalnızca kontrol içindir (özniteliğe girmez): `benign` kaynağın hiç `attack` penceresi olmamalı, A2'nin hem benign (ilk 30 sn) hem attack pencereleri olmalı.

**Nasıl anlarım ki her şey yolunda?**

| Kontrol | Yolunda | Sorun var |
|---|---|---|
| Oturum içi paket | On binlerce | Birkaç yüz veya 0 → yakalama çalışmamış |
| Toplam pencere | ~190-210 | Çok düşük → saldırı erken durmuş olabilir (bkz. decisions.md) |
| `attack` pencere | ~90 | 0 → etiket/zaman çizelgesi eşleşmiyor |
| Macro-F1 | 0.95-1.0 | Çok düşük → bize haber verin |

Ayrıca `data/` klasöründe `features_nosec_p1_r1.csv` oluşmuş olmalı; her satır bir zaman penceresi, `A_` sütunları öznitelikler, son sütun etiket.

**Bu çıktıyı aldıysanız kurulumunuz ekibin geri kalanıyla aynı durumda demektir. 🎉**

---

## 7. Sonuçları okuma

**F1 = 1.0 çıktı, yani modelimiz mükemmel mi?** Hayır. Bu sayı yalnızca hattın uçtan uca çalıştığını gösterir; bir araştırma bulgusu değildir:

- Saldırgan saniyede yüzlerce istek atarken normal istemci saniyede bir istek atıyor. Bu kadar farklı hızları tek bir öznitelik bile ayırır.
- Tek bir oturum kaydettik; eğitim ve test pencereleri aynı akışlardan geliyor. Bu, gerçek değerlendirmede kesinlikle kaçınacağımız bir veri sızıntısı türüdür.

Gerçek değerlendirme şunlarla yapılacak: 4 güvenlik modu × 3 ağ profili × 5 tekrar = **60 bağımsız oturum**, oturum düzeyinde eğitim/test bölmesi, 5 saldırı sınıfı ve kısayol öğrenme denetimi.

---

## 8. Sorun giderme

| Hata / belirti | Sebep | Çözüm |
|---|---|---|
| `Cannot connect to the Docker daemon` / `error during connect` | Docker Desktop kapalı | Docker Desktop'ı açın, "Engine running" olmasını bekleyin |
| `no configuration file provided: not found` | Yanlış klasördesiniz | `cd testbed` ile test yatağı klasörüne geçin |
| `services.build must be a mapping` veya `mapping key ... already defined` | `docker-compose.yml`'de girinti hatası | Servis adları (`attacker:`) **2 boşluk**, altındaki alanlar (`build:`) **4 boşluk** içeride olmalı. **Tab kullanmayın**, yalnızca boşluk. Düzeltip `docker compose config` ile kontrol edin. |
| `Pool overlaps with other one on this address space` | `172.28.0.0/16` adres aralığı bilgisayarınızda başka bir ağla çakışıyor (VPN olabilir) | VPN'i kapatın veya `docker network prune` çalıştırın. Olmazsa ekibe haber verin, adres aralığını birlikte değiştirelim. |
| `OTURUM HATASI: ...` ile hemen kapandı | Mod/metadata tutarsız (örn. `MODE=nosec` + `COOKIE`, ya da `MODE=dtls` ama `COOKIE` yok) | Başlatma komutundaki değişkenleri düzeltin (5.3) |
| `PSK dosyasi yok` | DTLS için PSK üretilmemiş | [5.2.1](#521-dtls-psk-yalnızca-dtls-modları-için-bir-kez)'i yapın |
| DTLS'te el sıkışma olmuyor / istemci susuyor | PSK 16 bayt değil | PSK dosyası 32 hex karakter olmalı; silip 5.2.1'i tekrar yapın |
| `benign-client` satırlarında `istek hatasi` | Sunucu henüz hazır değil | İlk birkaç satırda normaldir. Sürekli devam ediyorsa `docker compose down` ve tekrar `up --build` |
| pcap dosyası yok veya 0 KB | `data` klasörü yok ya da yakalama başlamadı | `data` klasörünü kontrol edin (5.2). `docker compose logs capture` ile yakalama konteynerinin hatasına bakın. |
| Analizde `UYARI: tek sinif var` | Saldırı fazı hiç trafik üretmemiş ya da etiket zaman çizelgesiyle eşleşmiyor | pcap, etiket ve `session_*.json` aynı çalıştırmadan mı? Üçünü silip 5. bölümü baştan yapın. |
| Analizde `FileNotFoundError` | pcap veya etiket dosyası eksik | 5.5'teki kontrolü yapın |
| Windows'ta `data` klasörüne erişim/izin hatası | Docker Desktop dosya paylaşımı | Docker Desktop → Settings → Resources → File sharing ayarlarını kontrol edin |
| Her şey karıştı, temiz başlamak istiyorum | — | `testbed` içinde: `docker compose down`, sonra `data` klasöründeki `.pcap`, `.json`, `.csv` dosyalarını silin, sonra 5.3'ten başlayın |

**Faydalı tanı komutları** (hepsi `testbed` içinde):

```
docker compose ps                    # Hangi konteyner çalışıyor, hangisi bitti?
docker compose logs attacker-a2      # A2 saldırganının bütün logları
docker compose logs capture          # Yakalama konteynerinin logları
docker compose logs --tail 20        # Bütün konteynerlerin son 20 satırı
```

Çözemediğiniz bir hata olursa: hatanın **tam metnini** ve çalıştırdığınız **komutu** ekip kanalına yazın. "Çalışmıyor" yerine hata metni, sorunu çözmeyi on kat hızlandırır.

---

## 9. Repo yapısı

```
.
├── contracts/            Ortak sözleşmeler: herkes bu formatlara uyar
│   ├── pcap_naming.md        pcap dosya adı kuralı
│   ├── session.md            Oturum zaman çizelgesi ve metadata sözleşmesi
│   ├── label_schema.json     Saldırı etiketi JSON şablonu
│   ├── csv_schema.md         Öznitelik CSV sütunları
│   └── decisions.md          Karar kaydı (tarih, karar, gerekçe)
│
├── testbed/              İP1 – Test yatağı
│   ├── docker-compose.yml    Bütün konteynerlerin tanımı (bir oturum = bir pcap)
│   ├── common/               Ortak kod: session.sh (metadata türetme) + coap_common.py
│   ├── cf-server/            CoAP sunucusu (Californium/Java; Docker içinde derlenir)
│   ├── server/               Eski aiocoap sunucusu (yalnızca referans)
│   ├── secrets/              DTLS PSK (Git'e GİTMEZ, bkz. 5.2.1)
│   ├── client/               Benign istemci (A2 ile aynı imaj)
│   ├── attacker/             A2: ele geçirilmiş düğüm saldırganı (tehdit modeli: decisions.md)
│   ├── capture/              Paket yakalama + oturum saati (tcpdump)
│   └── data/                 Üretilen kayıtlar (Git'e GİTMEZ)
│
├── pipeline/             İP3 – Öznitelik çıkarma ve model 
│   ├── extract_features.py
│   └── evaluate.py
│
└── paper/                Makale kaynakları
```

### Sözleşmeler neden önemli?

- **İP1 (test yatağı)** `pcap_naming.md` kuralına uyan pcap dosyaları üretir.
- **İP2 (saldırı)** `label_schema.json` şablonuna uyan etiket dosyaları üretir.
- **İP3 (analiz)** bu ikisini okur ve `csv_schema.md` formatında CSV üretir.

**Sözleşme dosyalarını tek başınıza değiştirmeyin.** Değişiklik gerekiyorsa konuşulur ve `decisions.md`'ye yazılır.

---

## 10. Ekip kuralları

### Commit etmeden önce

Bu repo **herkese açık** yayınlanacak. Her commit'ten önce:

```
git status
```

Listede şunlardan biri varsa **commit etmeyin**, ekibe haber verin:

- `.pcap`, `.csv` veya `data/` altında bir dosya (veri Zenodo'ya gidecek, Git'e değil)
- `.pem`, `.key`, `.crt`, `.psk` veya adında `secret` geçen bir dosya (anahtarlar)
- `.env` dosyası
- `.vscode/`, `.idea/` klasörleri (bilgisayarınızın yollarını içerebilir)

`.gitignore` bunların çoğunu otomatik engeller, ama son kontrol sizin sorumluluğunuzda. Bir dosyanın neden görünmediğini merak ederseniz:

```
git check-ignore -v <dosya-adı>
```

> **Yanlışlıkla gizli bir şey commit ettiyseniz:** Sadece dosyayı silip yeni commit atmak **yetmez**, dosya Git geçmişinde kalır. Push etmeden önce fark ettiyseniz ekibe yazın; push ettiyseniz o anahtarı/parolayı **geçersiz sayın ve yenisini üretin**.

### "Bitti" tanımı

Bir görev, kodu yazıldığında değil, şu üç koşul sağlandığında bitmiş sayılır:

1. Repoya push edilmiş,
2. **Başka bir ekip üyesinin bilgisayarında** bu README'deki adımlarla sorunsuz çalışmış,
3. Kısa bir notla belgelenmiş (bu README veya `decisions.md`).

---

## Lisans

Kod ve veri seti lisansı yayın aşamasında belirlenecek (kod için MIT veya Apache-2.0, veri seti için CC BY 4.0 düşünülüyor).
