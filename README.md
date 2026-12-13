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

### 5.3 Test yatağını başlatma

```
docker compose up --build
```

`--build` ile Docker önce imajları kurar, sonra konteynerleri başlatır.

**Ne kadar sürer?**
- **İlk çalıştırma:** 3-5 dakika (imajlar internetten indirilip kuruluyor). Bu sırada `=> [attacker 2/4] RUN pip install ...` gibi satırlar akar. Normaldir, bekleyin.
- **Sonraki çalıştırmalar:** Kurulum atlanır, saldırının kendisi yaklaşık **1 dakika** sürer.

**Bu terminal artık meşgul.** Logları canlı gösterir, kapatmayın.

✅ **Beklenen loglar (bu sırayla):**

```
coap-server    | CoAP sunucusu 5683/udp portunda hazir (NoSec)
benign-client  | Benign istemci basladi, hedef: coap-server
benign-client  | GET /time -> 2.05 Content
benign-client  | GET /time -> 2.05 Content
attacker       | Saldiri basladi mac=02:42:ac:1c:00:1e sure=45.0s
...  (yaklaşık 45 saniye boyunca benign-client satırları akmaya devam eder)
attacker       | Saldiri bitti, etiket yazildi: labels_nosec_p1_r1.json
attacker exited with code 0
```

`mac=` sonrasındaki adres sizde farklı olabilir, önemli değil.

**Nasıl anlarım ki her şey yolunda?**

| Gördüğünüz | Anlamı | Ne yapın |
|---|---|---|
| `coap-server` hazır satırı + `GET /time -> 2.05 Content` satırları akıyor | Sunucu ve istemci konuşuyor | Beklemeye devam |
| `Saldiri basladi` geldi | Saldırı başladı | Yaklaşık 45 saniye bekleyin |
| `Saldiri bitti, etiket yazildi` geldi | **Kayıt tamamlandı** | 5.4'e geçin |
| `Saldiri basladi` geldi ama 2 dakika geçti, `bitti` yok | Saldırgan takıldı | Bkz. [Sorun giderme](#8-sorun-giderme) |
| `GET /time` satırlarında `istek hatasi` yazıyor | İstemci sunucuya ulaşamıyor | Bkz. [Sorun giderme](#8-sorun-giderme) |

### 5.4 Test yatağını durdurma

`Saldiri bitti` satırını gördükten sonra **ikinci bir terminal açın**, `testbed` klasörüne gidin ve:

```
docker compose down
```

> Neden ikinci terminal? İlk terminal logları göstermekle meşgul. Alternatif olarak ilk terminalde `Ctrl + C` tuşlarına basıp ardından aynı terminalde `docker compose down` yazabilirsiniz.

✅ **Beklenen:** Her konteyner için `Removed` satırları ve `Network testbed_iot_net Removed`.

### 5.5 Kayıtları kontrol etme

```
# Windows (PowerShell)
dir data

# macOS / Linux
ls -lh data
```

✅ **Beklenen:** İki yeni dosya:

| Dosya | İçeriği | Beklenen boyut |
|---|---|---|
| `pcap_nosec_p1_r1.pcap` | Yakalanan bütün paketler | Birkaç MB ile onlarca MB arası |
| `labels_nosec_p1_r1.json` | Saldırganın MAC adresi ve saldırının başlangıç/bitiş zamanı | 1 KB'tan küçük |

❌ **pcap dosyası yoksa veya boyutu 0 ise:** Bkz. [Sorun giderme](#8-sorun-giderme).

İsterseniz etiket dosyasını açıp bakın (Not Defteri veya VS Code ile). `attacker_mac` alanındaki adres, 5.3'teki `Saldiri basladi mac=...` satırındaki adresle **aynı** olmalı. Bu adres etiketlemenin anahtarıdır.

**İki dosya da varsa test yatağı tamam. Analize geçin.**

---

## 6. Analiz hattını çalıştırma

> **📁 Bu komut da `testbed` klasörünün içinde çalıştırılır.**

```
docker compose --profile analysis run --rm pipeline
```

Bu komut ne yapar?
- `pipeline` konteynerini kurar ve çalıştırır (`--profile analysis`: bu konteyner normal `up` ile başlamaz, yalnızca böyle elle çağrılınca çalışır).
- `data/` içindeki pcap ve etiket dosyalarını okur.
- Trafiği 1 saniyelik pencerelere böler, her pencere için öznitelik hesaplar.
- Saldırganın MAC adresine göre her pencereyi `attack` veya `benign` olarak etiketler.
- Bir Random Forest modeli eğitir ve sonucu basar.
- `--rm`: iş bitince konteyneri siler.

**Ne kadar sürer?** İlk sefer kurulumla birlikte 1-2 dakika. Paketlerin okunması da paket sayısına göre bir dakika kadar sürebilir; ekranda bir süre hiçbir şey yazmaması normaldir.

✅ **Beklenen çıktı (sayılar sizde biraz farklı olacak):**

```
107722 paket okundu, 103 pencere olustu
CSV yazildi: /data/features_nosec_p1_r1.csv
label
benign    66
attack    37

Macro-F1: 1.0
Karmasiklik matrisi [benign, attack]:
[[20  0]
 [ 0 11]]
```

**Nasıl anlarım ki her şey yolunda?**

| Kontrol | Yolunda | Sorun var |
|---|---|---|
| Paket sayısı | On binlerce (örn. 50.000-150.000) | Birkaç yüz veya 0 → yakalama çalışmamış |
| `label` altında iki sınıf | Hem `benign` hem `attack` var | `UYARI: tek sinif var` → etiketleme çalışmamış |
| `attack` pencere sayısı | 30-46 civarı | 0 → MAC eşleşmiyor |
| Macro-F1 | 0.95-1.0 arası | Çok düşük → bize haber verin |

Ayrıca `data/` klasöründe üçüncü bir dosya oluşmuş olmalı: `features_nosec_p1_r1.csv`. Excel ile açıp bakabilirsiniz; her satır bir zaman penceresi, `A_` ile başlayan sütunlar öznitelikler, son sütun etiket.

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
| `Saldiri basladi` geldi, 2 dakika geçti, `bitti` yok | `attacker.py` eski sürüm | `git pull` ile son sürümü alın, `docker compose up --build` ile yeniden kurun |
| `benign-client` satırlarında `istek hatasi` | Sunucu henüz hazır değil | İlk birkaç satırda normaldir. Sürekli devam ediyorsa `docker compose down` ve tekrar `up --build` |
| pcap dosyası yok veya 0 KB | `data` klasörü yok ya da yakalama başlamadı | `data` klasörünü kontrol edin (5.2). `docker compose logs capture` ile yakalama konteynerinin hatasına bakın. |
| Analizde `UYARI: tek sinif var` | Etiket dosyasındaki MAC pcap'te bulunamadı | pcap ve etiket dosyası aynı çalıştırmadan mı? İkisini silip 5. bölümü baştan yapın. |
| Analizde `FileNotFoundError` | pcap veya etiket dosyası eksik | 5.5'teki kontrolü yapın |
| Windows'ta `data` klasörüne erişim/izin hatası | Docker Desktop dosya paylaşımı | Docker Desktop → Settings → Resources → File sharing ayarlarını kontrol edin |
| Her şey karıştı, temiz başlamak istiyorum | — | `testbed` içinde: `docker compose down`, sonra `data` klasöründeki `.pcap`, `.json`, `.csv` dosyalarını silin, sonra 5.3'ten başlayın |

**Faydalı tanı komutları** (hepsi `testbed` içinde):

```
docker compose ps                    # Hangi konteyner çalışıyor, hangisi bitti?
docker compose logs attacker         # Saldırganın bütün logları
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
│   ├── label_schema.json     Saldırı etiketi JSON şablonu
│   ├── csv_schema.md         Öznitelik CSV sütunları
│   └── decisions.md          Karar kaydı (tarih, karar, gerekçe)
│
├── testbed/              İP1 – Test yatağı
│   ├── docker-compose.yml    Bütün konteynerlerin tanımı
│   ├── cf-server/            CoAP sunucusu (Californium/Java; Docker içinde derlenir)
│   ├── server/               Eski aiocoap sunucusu (yalnızca referans)
│   ├── secrets/              DTLS PSK (Git'e GİTMEZ, bkz. 5.2.1)
│   ├── client/               Normal trafik üreten istemci
│   ├── attacker/             Saldırı araçları 
│   ├── capture/              Paket yakalama (tcpdump)
│   └── data/                 Üretilen kayıtlar (Git'e GİTMEZ)
│
├── pipeline/             İP3 – Öznitelik çıkarma ve model 
│   └── extract_and_train.py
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
