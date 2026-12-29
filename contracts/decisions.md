Karar: Dikey dilim için yakalama noktası, ayrı bir router konteyneri yerine sunucunun ağ alanını paylaşan bir tcpdump yan-konteyneri (sidecar) olacak. Sebep: Docker köprü ağı anahtarlamalıdır; pasif bir dinleyici başka konteynerlerin trafiğini göremez. Gerçek bir inline router iki alt ağ + IP yönlendirme + rota ayarı ister; bu, yeni başlayan biri için dilimi gereksiz yere riske atar. Sunucu merkezi düğüm olduğu için (amplifikasyonda yansıtıcı da odur) sunucuda yakalamak dilim için yeterli ve güvenilirdir. Kurban düğümü + IP sahteleme + gerçek router'a 3. haftada geçilecek.

Yakalama arayüzü eth0, çünkü MAC etiketlemesi tam Ethernet çerçevesi gerektiriyor.
Dilimde granülerlik 1 saniyelik pencere, çünkü aiocoap istemcisi tek soket kullanıyor ve saldırı tek akış oluşturuyor.

DTLS spike sonucu (spike/dtls-library, aiocoap 0.4.17 + DTLSSocket 0.2.3 / tinydtls): PSK ile CoAPS uçtan uca çalışıyor (5/5 GET başarılı). pcap'te tam DTLS 1.2 PSK el sıkışması görülüyor (ClientHello → HelloVerifyRequest → ClientHello+cookie → ServerHello/ServerHelloDone → ClientKeyExchange → CCS/Finished); sonrasında yalnızca şifreli AppData kayıtları var. Çalıştırmak için: testbed/docker-compose.dtls-spike.yml.
Tuzaklar (kaynaktan doğrulandı): (1) tinydtls_server transport'u AIOCOAP_DTLSSERVER_ENABLED yoksa açılmıyor, hata da vermiyor; transports=["tinydtls_server"] açıkça verilmeli. (2) bind portu temel CoAP portu sayılıyor, DTLS portu bind+1 oluyor; bind=(adres, None) → 5684. (3) DTLS sunucusu 0.0.0.0'a bağlanamıyor, konteyner IP'si verilmeli. (4) DTLSSocket'in wheel'i yok; imajda gcc make autoconf automake libtool pkg-config gerekiyor. (5) tinydtls en fazla 16 baytlık PSK kabul ediyor (DTLS_PSK_MAX_KEY_LEN); daha uzununda hata vermiyor, el sıkışma zaman aşımına düşüyor.
Açık soru: tinydtls'te cookie doğrulaması koşulsuz (dtls.c, dtls_0_verify_peer), kapatacak bayrak yok. Yani bu kütüphaneyle yalnızca dtls-cookie-on üretilebiliyor. dtls-cookie-off için ya tinydtls'e yama (doğrulamayı atlamak) ya da cookie'yi seçmeli yapan bir kütüphane (ör. OpenSSL tabanlı libcoap) gerekiyor.

DTLS spike, Californium yarısı (Californium/Scandium 3.14.0, son kararlı sürüm; 4.0 hâlâ milestone): cookie native yapılandırmayla açılıp kapanıyor: DtlsConfig.DTLS_USE_HELLO_VERIFY_REQUEST (varsayılan true; DTLSConnector bu bayrak false ise cookie doğrulamasını atlıyor). Mevcut aiocoap/tinydtls istemcisi Scandium sunucusuyla değiştirilmeden konuşuyor (TLS_PSK_WITH_AES_128_CCM_8), iki modda da 5/5 GET başarılı. pcap'ler: cookie-on → ClientHello → HelloVerifyRequest → cookie'li ClientHello → ServerHello…; cookie-off → ClientHello → doğrudan ServerHello (HelloVerifyRequest yok). cf-oscore 3.14.0 Maven'den çözülüyor ve sınıf yolunda. Çalıştırmak için: COOKIE=on|off ile testbed/docker-compose.cf-spike.yml.
Karar kuralına göre (cookie native olarak açılıp kapanıyor + OSCORE modülü var) Californium kazanıyor.

Karar (DTLS spike kapandı): Seçenek B. CoAP sunucu yığını Californium (Scandium DTLS, cf-oscore OSCORE), sürüm 3.14.0'a sabit. tinydtls'e yama yapılmayacak. dtls-cookie-on/off modları yalnızca DtlsConfig.DTLS_USE_HELLO_VERIFY_REQUEST bayrağıyla ayrışır. Üç mod (NoSec, OSCORE, DTLS) aynı sunucu yığınında çalışır. Sadece sunucu konteyneri Java olur; istemci, saldırgan, yakalama ve pipeline Python'da kalır ve aiocoap kullanmaya devam eder. Sebep: cookie'nin native yapılandırmayla açılıp kapanması, kaynak yamasına göre daha tekrarlanabilir ve makalede daha kolay savunulur; ayrıca OSCORE modu da aynı yığında kalır. Java derlemesi Docker içinde yapıldığı için yerel kurulum gerekmez. aiocoap/tinydtls spike dosyaları (server/dtls_probe.py, docker-compose.dtls-spike.yml) sadece referans olarak tutuluyor.

Karar: DTLS PSK repoda tutulmaz. Herkes kendi makinesinde rastgele 16 bayt üretip testbed/secrets/dtls_psk dosyasına hex olarak yazar (README 5.2.1); dosya gitignore'da. Konteynerler bunu Docker secret olarak /run/secrets/dtls_psk yolundan okur (PSK_FILE ile değiştirilebilir).

Karar: Sunucu Californium'a taşındı (feat/cf-server-nosec, iterasyon 1). testbed/cf-server, MODE=nosec|dtls ve COOKIE=on|off ile tek imajdan çalışıyor. Davranış eski aiocoap sunucusuyla eşitlendi: blok boyutu 1024 (Californium varsayılanı 512) ve Content-Format yok. Doğrulama: aynı koşullarda (46-47 sn) paket boyutları birebir aynı; istek 73/74 B, /large yanıtı 1073/1074 B, /time 65→75 B. Macro-F1 1.0.
Bulgu ve düzeltme: Yakalama, eski sunucuda da ~%19 paket düşürüyordu (131.230 paketten 24.612'si). Sebep, tcpdump -U'nun Windows bind mount'una paket başına yazması. -B 65536 eklendi, -U çıkarıldı ve tcpdump exec ile başlatılıyor; düşen paket 0. Bu düzeltmeden önceki pcap'ler (7 Aralık nosec_p1_r1 dahil) eksik ve veri setinde kullanılmamalı.
Not: 7 Aralık referansı 91 sn sürmüş, --abort-on-container-exit ile koşular ~46 sn sürüyor. Pencere sayısı koşu süresine bağlı olduğundan oturum süresi sözleşmeye yazılmalı (açık iş).

Karar: Tehdit modeli (feat/dtls-slice, iterasyon 2). Her saldırı oturumu iki saldırgan sınıfından birine aittir; etiket JSON'unda threat_model alanıyla belirtilir.
- A1, dış saldırgan / el sıkışma saldırısı: Hiçbir kimlik bilgisi yok; konteynere secret bağlanmaz. Saldırıları: ClientHello flood (cookie-on ve cookie-off ayrı ayrı) ve sahte kaynaklı amplifikasyon. DTLS'in el sıkışma öncesi yüzeyini ölçer. Sahte kaynak için kurban düğümü ve IP sahteleme gerektiğinden 3. haftaya kaldı; iterasyon 2'nin kapsamında değil.
- A2, ele geçirilmiş meşru düğüm: Geçerli PSK'ya sahiptir; benign istemciyle aynı secret'ı bağlar, aynı imajı kullanır. /large amplifikasyonunu coaps:// üzerinden, şifreli kanalın içinden yapar. Gerekçe: PSK'lı IoT dağıtımlarında anahtar cihazda durur. Fiziksel erişim, firmware açığı ya da tedarik zinciri yoluyla ele geçirilen bir cihaz meşru güvenlik ilişkisini saldırgana devreder. Yani A2 "içeriden birine anahtar verdik" demek değil, düğüm kompromizasyonudur. Kanal düzeyindeki şifreleme bu saldırganı durdurmaz, yalnızca trafiğini gözlemciden gizler.
- A2 davranışı (iki faz, tek konteyner, tek güvenlik ilişkisi): [0, ATTACK_START_OFFSET_S) aralığında benign istemciyle aynı desende davranır (aynı PSK, periyodik GET /time, U(0,5; 2,0) s aralık). ATTACK_START_OFFSET_S anında ele geçirilmiş sayılır ve aynı DTLS oturumu (aynı soket, aynı akış) üzerinden oturum sonuna kadar /large amplifikasyonuna geçer. Gerçek başlangıç/bitiş zaman damgaları etiket JSON'una yazılır.
- Ölçüm notu: Modlar arasında tespit edilebilirliğin ne kadar düştüğü A2 üzerinden ölçülür. Çünkü A2, şifrelemenin gözlemciden sakladığı içeriğin (istek yolu, yanıt kodu) tespit için ne kadar gerekli olduğunu doğrudan test eder. A1'in el sıkışma yüzeyi DTLS'e özgü olduğu için NoSec ile karşılaştırılamaz.
- Etiketleme zaman pencerelidir, MAC'e göre değil: Bir pencere, A2 kaynağının saldırı zaman aralığına düşen trafiğini içeriyorsa "attack", aksi halde "benign" olur. MAC yalnızca paketi kaynağa eşlemek için kullanılır, özniteliğe girmez. Eski "saldırganın MAC'i = attack" kuralı kaldırıldı: bu kural, A2'nin benign fazını da saldırı sayıp kaynağın kendisini sızdırıyordu.

Bulgu (feat/dtls-slice): aiocoap bir flood üreteci değil. 16-bit MID uzayı EXCHANGE_LIFETIME (247 sn) boyunca tutulduğundan, ~265/sn üstü sürekli istek hızı MID uzayını ~30 sn'de tüketiyor ve istemci sessizce (hata vermeden) duruyor. İlk denemede 20 worker × CON ~4000/sn üretip t≈58'de durdu; saldırı penceresi 90'dan 41'e düşmüştü. Düzeltme: saldırgan sürdürülebilir bir hızda (ATTACK_RATE_PER_S=150, paylaşılan zamanlayıcı) ve NON (transport_tuning=aiocoap.Unreliable, ACK beklemeden) flood yapıyor. Amplifikasyon oranı (yanıt/istek ~14.5x) hızdan bağımsız olduğu için 150/sn hâlâ gerçek bir amplifikasyon flood'u ve benign'in (~1/sn) 150 katı. Sonuç: 90/90 saldırı penceresi dolu, oturum başına ~190-210 pencere (sözleşme hedefi). Not: Yüksek yoğunluklu bir saldırgan gerekirse ileride tinydtls yerine libcoap/C tabanlı bir istemciye geçilebilir; şimdilik kapsam dışı.
Not (Macro-F1): A2 artık benign fazı da ürettiği ve etiketleme zaman-pencereli olduğu için kaynak-kararlı sızıntı kalktı; yine de Macro-F1 1.0 çıkıyor. Sebep: amplifikasyon hacimsel bir saldırı (saldırı penceresi ~300 paket, benign pencere ~2-4), A-öznitelikleriyle (IP/port/zaman olmadan) bile apaçık ayrışıyor. Tek oturum, bulgu değil. OSCORE/DTLS payload gizlendiğinde tespit edilebilirlik düşüşü asıl burada görülecek.

Karar: Saldırı taksonomisi — hacimsel vs semantik (feat/fuzzing-bfeatures, iterasyon 3). İki saldırı sınıfı, iki bağımsız eksen:
- amplification (hacimsel): /large'a sürdürülebilir ~150/sn NON flood. Sinyal HACİMDE: paket/bayt sayısı, boyut. A-öznitelikleriyle (jenerik akış) her modda yakalanır; şifreleme bunu gizlemez çünkü hacim şifreli kanalda da görünür.
- fuzzing (semantik): benign hızında (~1/sn), benign hedefine (GET /time) giden ama option YAPISI bozuk istekler (bilinmeyen kritik option, tekrarlı tekil option, tanıma aykırı uzunluk, çelişkili kombinasyon). Sinyal option YAPISINDA, hacimde değil. Yalnızca CoAP payload'u parse edilebiliyorsa (NoSec) B-öznitelikleriyle görünür; DTLS'te payload şifreli olduğu için B dejenere olur ve bu saldırı sınıfı maskelenir.
İkisi de gerekli: tek bir saldırı türü şifrelemenin tespit üzerindeki etkisini ölçemez. Hacimsel saldırı "şifreleme hacmi gizlemez" ucunu, semantik saldırı "şifreleme içeriği/yapıyı gizler" ucunu temsil eder. Modlar-arası tespit edilebilirlik düşüşü asıl semantik saldırıda görülür.

Karar: B-öznitelik tasarımı. B_ öznitelikleri CoAP mesajının option YAPISI/semantiğidir ve yalnızca UDP payload aiocoap.Message.decode ile parse edilebiliyorsa anlamlıdır (DTLS'te parse başarısız -> B_parse_ok=0, diğerleri 0). B_: parse_ok, code, type, opt_count, opt_unknown_count (bilinmeyen KRİTİK option), opt_repeat_count (tekil olması gereken tekrarlı option), opt_badlen_count (tanıma aykırı uzunluk), uri_path_depth, uri_path_len, query_count, payload_len. KESİNLİKLE HARİÇ (kimlik/sayaç, kısayol riski): token, token-length, Message-ID, Partial IV, her türlü sıra/sayaç. Pipeline hem A_ hem B_ için izin listesi assert'i çalıştırır; FORBIDDEN_TOKENS token/tkl/mid/msgid/seq/piv ile genişletildi. B kova (akış×pencere) başına toplanır: anomali sayımları MAX (tek fuzz mesajı pencereyi işaretler), code/type/opt_count/payload ortalama.

Karar: "Her modda aynı vektör, şifreleme maskeler." Aynı saldırı vektörü üç modda da AYNEN üretilir (aynı istemci kodu, aynı istek deseni); modlar arasındaki tek fark güvenlik katmanıdır. Böylece tespit edilebilirlikteki fark yalnızca şifrelemeye atfedilebilir — saldırının kendisi değişmediği için. Fuzzing NoSec'te B ile görünür, DTLS'te (cookie-on≈cookie-off) B dejenere.

Bulgu (ÖNEMLİ, metodoloji): Tek oturumda A-only Macro-F1 bir tespit-edilebilirlik ölçütü DEĞİLDİR. Sentetik benign trafiğin boyut varyansı ~0 olduğundan (GET /time hep aynı boyut), fuzzing istekleri option baytları yüzünden ~18 bayt daha büyük ve Random Forest bu sabit farkı in-sample ezberleyip A-only'de de 1.0 verir. Yani fuzzing'in "A'ya görünmez" olması tek oturumda gösterilemez; bunun için gerçek protokol gerekir (60 oturum, oturum-seviyesi eğitim/test bölmesi, leave-one-attack-out), çünkü orada RF oturuma özgü boyut artefaktını ezberleyemez. Tek oturumda ROBUST ve anlamlı olan: B_parse_ok ve B-only'nin şifreleme sınırıyla değişimi (NoSec'te B bilgilendirici, DTLS'te dejenere). Çıktı bu yüzden A-only, B-only, A+B üçlü ablasyonu ve B_parse_ok'u birlikte raporlar; A-only için açık uyarı basar.

Beklenen 2×2×2 (hipotez, 60 oturumluk çalışmada test edilecek): amplifikasyon tüm modlarda A ile ~1.0 (hacim şifrelemeden bağımsız). fuzzing NoSec'te B-only yüksek (yapı görünür), DTLS'te (cookie-on≈cookie-off) B-only ~şans seviyesi (B dejenere, B_parse_ok=0). cookie-on ve cookie-off birbirine yakın olmalı (A2 geçerli PSK'ya sahip olduğu için el sıkışma farkı A2'yi etkilemez).

Sınırlama: aiocoap DTLS/UDP transport'u üzerinden bayt-düzeyi geçersiz paket gönderemiyor; fuzzing yalnızca kütüphanenin ifade edebildiği protokol-anomalileriyle (option seviyesinde) sınırlı. Daha derin parser fuzzing (bozuk TLV, geçersiz uzunluk alanları) için ham soket tabanlı bir araç gerekir; iterasyon 3 kapsamı dışı, decisions.md'de açık iş.

Gözlenen 2×2×2 (feat/fuzzing-bfeatures, r1, p1; sütunlar: A-only / B-only / A+B Macro-F1, B_parse_ok). TEK OTURUM, BULGU DEĞİL:
  amplification  nosec           1.00 / 1.00 / 1.00   parse_ok=1.00
  amplification  dtls-cookie-on  1.00 / 0.36 / 1.00   parse_ok=0.00
  amplification  dtls-cookie-off 1.00 / 0.35 / 1.00   parse_ok=0.00
  fuzzing        nosec           1.00 / 1.00 / 1.00   parse_ok=1.00
  fuzzing        dtls-cookie-on  1.00 / 0.38 / 0.98   parse_ok=0.00
  fuzzing        dtls-cookie-off 1.00 / 0.39 / 1.00   parse_ok=0.00
Okuma: B-only sütunu şifreleme sınırını temiz gösteriyor — NoSec'te 1.00 (B bilgilendirici), tüm DTLS'te ~şans (0.35-0.39, B dejenere, B_parse_ok=0); cookie-on≈cookie-off (A2'nin geçerli PSK'sı el sıkışma farkını etkisizleştiriyor). A-only her hücrede 1.00; beklendiği gibi tek oturumda tespit-edilebilirlik ölçütü değil (yukarıdaki metodoloji bulgusu). NoSec amplifikasyonda B-only=1.00 çünkü B_payload_len 1024 baytlık yansımayı görüyor; yani NoSec'te hem hacim hem yapı görünür, asıl kayıp DTLS'te B'nin çökmesi. 6 oturumun pcap/features/labels dosyaları testbed/data'da (gitignore'da).

Karar: Fuzzing'i benign'e boyut-eşleme (feat/fuzz-size-match, iterasyon 4). Bağlanır: H3 (semantik saldırı DTLS altında ~tespit edilemez), ayrıca RQ2/RQ3. Gerekçe: İterasyon 3'te fuzz paketleri option baytları yüzünden benign'den ~18 bayt büyüktü; AEAD (AES-128-CCM-8, dolgu yok) düz metin boyutunu koruduğu için bu fark DTLS'ten aynen geçip A_size_* ile fuzzing-DTLS'i tespit edilebilir kılıyordu (A+B=1.00). Bu, oturum-split ile düzelmez (fark kararlı ve moddan bağımsız). H3'ü gerçekçi bir tespit ediciyle sınamak için saldırının benign'e metadata-eşli olması gerekir.
Mekanizma: (1) benign boyut-çeşitlendirildi: common/coap_common.time_request, GET /time'ı geçerli bir Uri-Query dolgusuyla hedef option-uzunluğuna (U(30,90) bayt) getirir; benign istemci ve A2 benign fazı bunu kullanır. (2) fuzz aynı time_request'i kullanır: hedef boyut anomaliden BAĞIMSIZ olduğundan benign ve fuzz'ın final boyut dağılımı aynıdır (çevrimdışı ölçüm: benign 66.9±16.4, fuzz 66.9±16.5 CoAP-payload bayt, 5 varyant da örtüşüyor). (3) fuzz anomalileri ELECTIVE (çift numara) tutuldu: sunucu bunları tolere edip benign gibi 2.05 döndürür, böylece YANIT boyutu da eşleşir; kritik/4.02 üreten anomali kullanılmaz. Hız zaten U(0.5,2.0) ile eşliydi. Pipeline B_opt_unknown_count artık tüm bilinmeyen option'ları sayar (yalnız kritik değil), çünkü fuzz elective unknown kullanıyor. pipeline sınıf-başı A_size_mean/std raporlar.

Gözlenen 2×2×2 (iterasyon 4, r1 p1; A-only / B-only / A+B, B_parse_ok). TEK OTURUM, BULGU DEĞİL:
  amplification  nosec           1.00 / 1.00 / 1.00   parse=1.00
  amplification  dtls-cookie-on  1.00 / 0.36 / 1.00   parse=0.00
  amplification  dtls-cookie-off 1.00 / 0.35 / 1.00   parse=0.00
  fuzzing        nosec           0.64 / 1.00 / 1.00   parse=1.00
  fuzzing        dtls-cookie-on  0.66 / 0.39 / 0.66   parse=0.00
  fuzzing        dtls-cookie-off 0.63 / 0.39 / 0.63   parse=0.00
Okuma (H3 destekleniyor): Boyut-eşleme ile fuzzing'de GERÇEKÇİ tam tespit edici A+B, NoSec'te 1.00 iken DTLS'te 0.64/0.63'e çöküyor; iterasyon 3'te boyut sızıntısı yüzünden DTLS'te de ~1.00 kalıyordu. Yani semantik saldırı yalnızca uygulama katmanı görünürken (NoSec, B ile) tespit ediliyor, şifreleme onu kaldırıyor. Amplifikasyon tüm modlarda A=1.00 (H2 destekleniyor; hacim şifrelemeden geçer). B-only tüm DTLS'te dejenere (0.35-0.39, parse_ok=0); NoSec'te 1.00. cookie-on≈cookie-off (A2 geçerli PSK'ya sahip). Kalıntı: fuzzing A-only/A+B ~0.64, tam şans 0.5 değil; sınıf-başı boyut dağılımları örtüşüyor (çevrimdışı birebir), kalan ~3.7 bayt ortalama farkı tek-oturum örnekleme gürültüsü ve RF in-sample ezberi — oturum-seviyesi split (60 oturum) ile kalkar. "tek oturum, bulgu değil" geçerli.
Sınırlama (sürüyor): aiocoap DTLS/UDP üzerinden bayt-düzeyi geçersiz paket gönderemiyor; fuzzing elective option seviyesiyle sınırlı. Daha derin parser fuzzing ham soket aracı ister; kapsam dışı.

Karar: Fuzzing residual boyut kanalını temizle (feat/fuzz-size-match-tight, iterasyon 5). Bağlanır: H3, RQ2/RQ3. İki düzeltme:
(1) Doğrusal pad. İterasyon 4'teki time_request Uri-Query değer uzunluğunu ayarlıyordu, ama CoAP option uzunluk kodlaması 12→13 baytta uzatılmış-uzunluk nibble'ına geçip +1 sıçratıyor; çok-option'lu varyantlar tam hedefe yakınsamıyordu. Düzeltme: Uri-Query değeri HER ZAMAN uzatılmış-uzunluk rejiminde (≥13 bayt) tutuluyor -> +1 değer baytı = +1 kodlama baytı (doğrusal), hedef tek hesapla tam vuruluyor. Çevrimdışı: benign ve 5 fuzz varyantı için opt.encode() dağılımı birebir (benign 79.6±17.6, fuzz 80.1±17.5; |Δort|=0.47, |Δstd|=0.07). SIZE_MIN en büyük varyant tabanı + eşiğin üstüne çekildi (50..110) ki pad her zaman ≥13 olsun.
(2) Yanıt da eşlenmeli. Önemli bulgu: ETAG'ı 9 bayt yapan (badlen) fuzz varyantını Californium 4.02 Bad Option ile reddediyordu; 4.02 yanıtı 2.05'ten büyük (attack yanıt ort 82 vs benign 75) ve bu fark şifreleme altında bile YANIT-boyutu yan-kanalından A'ya sızıyordu (14/70 istek 4.02). Yani sunucunun REDDETTİĞİ bir semantik anomali, salt istek boyutu eşlense bile yanıtla tespit edilebilir kalır — bu H3'ü keskinleştirir: "gerçekten metadata-eşli" semantik saldırı, sunucunun KABUL ettiği (2.05 döndürdüğü) anomalilerle sınırlıdır. Fuzz artık yalnız kabul edilen anomaliler kullanıyor: bilinmeyen ELECTIVE option (RFC 7252: elective bilinmeyen mutlaka yok sayılır) ve tekil option tekrarı. Badlen/kritik-reddi AYRI (A-tespit edilebilir) bir saldırı sınıfıdır; ileride ayrıca ölçülebilir (açık iş).

Gözlenen 2×2×2 (iterasyon 5, r1 p1; A-only / B-only / A+B, B_parse_ok). TEK OTURUM, BULGU DEĞİL:
  amplification  nosec           1.00 / 1.00 / 1.00   parse=1.00   (hacimsel)
  amplification  dtls-cookie-on  1.00 / 0.35 / 1.00   parse=0.00
  amplification  dtls-cookie-off 1.00 / 0.35 / 1.00   parse=0.00
  fuzzing        nosec           0.43 / 1.00 / 1.00   parse=1.00
  fuzzing        dtls-cookie-on  0.70 / 0.39 / 0.70   parse=0.00
  fuzzing        dtls-cookie-off 0.55 / 0.39 / 0.53   parse=0.00
Sınıf-başı on-wire boyut (benign / attack, bayt): fuzzing-nosec 102.5±8.4 / 101.9±7.8 (Δort 0.64); dtls-on 130.4±8.8 / 129.0±8.9 (Δort 1.43); dtls-off 130.6±9.2 / 130.5±9.2 (Δort 0.19). Paket/pencere benzer (~2.2-2.3).
Okuma (H3 destekleniyor, dürüst): İstek+yanıt boyut dağılımları eşlendikten sonra fuzzing A-only şans etrafına dağıldı (0.43/0.70/0.55) — iterasyon 4'teki tutarlı ~0.64 residual KALKTI. cookie-on'daki 0.70 ile cookie-off'taki 0.55 arasındaki fark tek-oturum örnekleme gürültüsü (fuzz trafiği iki modda aynı; boyut Δort 1.43 vs 0.19). Asıl, sağlam sinyal B-only'nin şifreleme sınırında çökmesi: fuzzing NoSec 1.00 -> DTLS 0.39 (parse_ok=0). Tam detektör A+B de fuzzing'de NoSec 1.00 -> DTLS 0.70/0.53. Amplifikasyon tüm modlarda A=1.00 (H2). Dürüstlük: A-only tam 0.5'e "zorlanmadı"; kalan dağınıklık tek-oturum gürültüsüdür ve 60-oturum oturum-seviyesi protokolüyle ortalanır; bulunan tek sistematik kanal (badlen->4.02->yanıt boyutu) kaldırıldı, gizlenmedi.

Karar: OSCORE modu eklendi (feat/oscore-mode, iterasyon 6). Bağlanır: RQ1 (görünürlük ekseninin orta noktası), H1 (monoton düşüş), H3 (semantik saldırının şifreleme altında gizlenmesi). Tesisat: Java sunucu MODE=oscore (cf-oscore 3.14.0, HashMapCtxDB + OSCoreCoapStackFactory.useAsDefault, düz UDP 5683); aiocoap istemci/saldırgan MODE=oscore'da FilesystemSecurityContext (secret.json runtime'da yazılır). Parametreler iki yığında ayna: AES-128-CCM-8 (AES-CCM-16-64-128), HKDF-SHA-256, master salt yok (aiocoap b"" == Californium null == 32 sıfır bayt, HKDF'de eşit). Benign ve A2 AYRI OSCORE düğümüdür: istemci sender-id'leri 01/02 (OSCORE_SENDER_ID), recipient-id 00; sunucu her ikisi için bir context (sid 00, rid 01 ve 02) kaydeder — aynı sender-id iki istemcide replay çakışması yaratırdı. Master secret Docker secret: /run/secrets/oscore_master_secret (README 5.2.2), repoya girmez.

Bulgu (ÖNEMLİ, interop tuzağı): aiocoap OSCORE transport'u (giden isteği koruyan) yalnızca oscore_missing_modules() boş dönerse yüklenir; bu TÜM modülleri ister: cbor2, cryptography, filelock, ge25519, lakers-python. Eksikse istemci HATA VERMEDEN düz metin gönderir (OSCORE option yok, Uri-Path açık) ve sunucu düz metni de kabul ettiği için "çalışıyor" görünür. İlk denemede ge25519+lakers eksikti; pcap'te OSCORE option (9) olmadığı ve Uri-Path görünür olduğu için yakalandı. Beş modül de kurulunca istek outer code=POST + OSCORE option(9) + Uri-Host (class U) oldu; Uri-Path/Uri-Query/method (class E) şifreli iç katmana geçti. Ders: OSCORE interop'u "istek başarılı mı" ile değil, pcap'te OSCORE option varlığı + iç option gizliliği ile doğrulanmalı.

Pipeline: yeni B-kodu gerekmedi. OSCORE'da try-parse dış-CoAP'ı çözer -> B_parse_ok=1, yalnız outer option'lar (Uri-Host, OSCORE option) görünür. Hiçbir B özniteliği OSCORE option'unun Partial IV/kid değerini okumaz (H4-dışlanan sayaç); yalnız yapısal kalır. Doğrulandı: fuzzing-oscore'da benign ve attack B kolonları BİREBİR AYNI (opt_count=1.50, unknown=0, repeat=0, uri_path_len=0) -> iç fuzz option'ları gizli.

Gözlenen 2×3×2 (iterasyon 6, r1 p1; A-only / B-only / A+B, B_parse_ok). TEK OTURUM, BULGU DEĞİL:
  amplification  nosec   1.00 / 1.00 / 1.00  parse=1.00
  amplification  oscore  1.00 / 1.00 / 1.00  parse=1.00
  amplification  dtls    1.00 / 0.36 / 1.00  parse=0.00
  fuzzing        nosec   0.57 / 1.00 / 1.00  parse=1.00
  fuzzing        oscore  0.50 / 0.52 / 0.49  parse=1.00
  fuzzing        dtls    0.48 / 0.38 / 0.43  parse=0.00
Görünürlük bulgusu (H1/H3): B_parse_ok üç kademeyi ayırır — nosec=1 (tam görünür), oscore=1 (dış-CoAP parse edilir ama iç içerik şifreli), dtls=0 (hiç parse edilmez). Metadata-eşli semantik saldırı (fuzzing) için tespit edilebilirlik: NoSec'te B/A+B=1.00, OSCORE'da ~şans (0.49-0.52), DTLS'te ~şans (0.38-0.43). Amplifikasyon (hacimsel) üç modda da A=1.00; ayrıca NoSec/OSCORE'da B=1.00 (yansıyan hacim outer payload boyutunda görünür), yalnız DTLS'te B_parse_ok=0 B'yi düşürür. cookie etkisi A2'yi değiştirmez (önceki iterasyonlar).
AÇIK SORU (H1 ifadesi gözden geçirilmeli, ekip kararı — tek başına YENİDEN YAZILMADI): İç-içerik semantik saldırı için OSCORE ≈ DTLS (ikisi de iç yapıyı gizler); tespit edilebilirlik monoton NoSec>OSCORE>DTLS değil, iki kademeli (NoSec >> OSCORE≈DTLS). OSCORE ile DTLS'in FARKI içerik tespitinde değil, dış-katman görünürlüğünde (B_parse_ok, outer yapı). Ayrı bir OSCORE orta-kademesi göstermek için dış-katman/class-U option hedefli bir saldırı gerekebilir (açık iş; charter doğrulama görevi #3 ile uyumlu).

Karar: Observe saldırısı (alt-sınıf iv, dış-katman) teşhis + düzeltme (feat/observe-attack, iterasyon 7). Bağlanır: H1 (üç kademeli eğri için dış-katman saldırısı), RQ1/RQ2; yanıt-boyutu yan-kanalı RQ5'e (charter'da henüz yok, bkz. rapor) bırakıldı.
Teşhis (WIP'te observe-oscore A-only=1.00): sebep yanıt boyutu. Benign yanıt 86 B, attack 88 B, ikisi de sabit (NoSec 75/75, DTLS 104/104). pcap'te OSCORE option(9) uzunluğu: benign yanıtlarda 0 B (sunucu isteğin nonce'unu kullanır), attack yanıtlarında 2 B = flag 0x01 (n=1, k=0) + 1 B Partial IV. Yani +2 B tamamen sunucunun kendi Partial IV'sinden geliyor: Californium OSCORE, Observe içeren isteğe verdiği yanıtta Partial IV koyuyor (RFC 8613 §4.1.3.5.2 / §8.3). Bunun için kaynağın gözlemlenebilir olması gerekmiyor: o sırada TimeResource gözlemlenebilir değildi, yanıtta Observe option yoktu ve Partial IV yine eklendi. Partial IV bir sayaçtır (H4) ve hiçbir öznitelik onu okumaz, ama uzunluğu on-wire boyuta yansıyor. İkinci kusur: TimeResource gözlemlenebilir değildi, sunucu Observe kaydını yok sayıyordu, yani saldırının sunucu-durum etkisi hiç oluşmuyordu.
Düzeltme: (1) TimeResource setObservable(true): Observe=0 GET bir ilişki kurar, yanıt Observe(6) taşır. changed() çağrılmaz: bildirim üretilmez, ilişkiler yalnız birikir. Sunucu 10 sn'de bir OBSERVE_RELATIONS logluyor (tanı, trafiğe etkisi yok). NoSec doğrulama: attack yanıtlarında opt6 len=0 (72/72), benign yanıtlarda yok; ilişki sayısı 0→72 (nosec), 72 (oscore), 74 (dtls), yani her kayıt yeni token = yeni ilişki. Benign trafik değişmedi (benign yanıt 75 B / 86 B / 104 B, önceki gibi). (2) aiocoap bu yanıtlardan sonra ek paket göndermiyor: üç modda da A2 istek:yanıt 1:1 (nosec 72:72, oscore 72:72, dtls 74:74); RST, iptal (Observe=1) veya yeniden kayıt yok. Not: bildirim hiç gönderilmediği için aiocoap'ın RST tetikleyecek bir durumu da oluşmuyor. (3) DTLS el sıkışması içeren pencereler (kayıt tipi 22/20) tüm sınıflarda değerlendirme ve CSV dışı (csv_schema.md); observe-dtls'te 2 benign / 0 attack pencere çıkarıldı. Bu, el sıkışmasının yalnız benign fazda olduğunu ve etiketi ele verebileceğini doğruluyor. (4) Pipeline sınıf başına istek ve yanıt boyutunu AYRI raporlar (SIZEDIAG; yalnız tanı, öznitelik değil). (5) aiocoap client/server/pipeline Dockerfile'larında kurulu sürüme (0.4.17) sabitlendi.

Gözlenen observe × 3 mod (iterasyon 7, r1 p1; A-only / B-only / A+B, B_parse_ok). TEK OTURUM, BULGU DEĞİL:
  observe  nosec           1.00 / 1.00 / 1.00  parse=1.00  hs_excl=0/0
  observe  oscore          0.90 / 1.00 / 1.00  parse=1.00  hs_excl=0/0
  observe  dtls-cookie-on  0.98 / 0.38 / 0.98  parse=0.00  hs_excl=2/0
Sınıf başına paket boyutu (bayt/paket, ort±std; benign / attack):
  nosec   istek 129.4±16.2 / 126.4±17.2   yanıt 75.0±0 / 76.0±0
  oscore  istek 142.1±17.6 / 145.4±16.7   yanıt 86.0±0 / 90.0±0
  dtls    istek 159.1±18.1 / 156.4±17.6   yanıt 104.0±0 / 105.0±0
Okuma: İstekler eşli (dağılımlar örtüşüyor). Yanıt farkı protokolün kendisinden geliyor ve dolguyla KAPATILMADI. NoSec'te +1 B (Observe option başlığı, değer 0 = boş). DTLS'te +1 B (şifreli iç Observe option, kayıt uzunluğuna yansıyor). OSCORE'da +4 B: 2 B Partial IV, 1 B dış Observe, ve muhtemelen 1 B şifreli iç Observe (çözülmeden doğrulanmadı). Sabit benign yanıta karşı bu fark, A-only'yi şifreleme altında da yüksek tutuyor. Yani "dış-katman sinyali DTLS'te gizli" beklentisi bu yanıt-boyutu kanalı açıkken sınanamaz. B-only beklendiği gibi ayrışıyor: NoSec ve OSCORE'da 1.00 (Observe dış katmanda görünür), DTLS'te 0.38 (parse=0). Bu, H1'in üç kademeli biçimini B ekseninde destekliyor; A ekseninde ise yanıt boyutu kanalı baskın. Yanıt-boyutu kanalı ayrı bir araştırma sorusu olarak (RQ5, dolgu/padding savunması) ele alınacak.

Karar: Benign profil + sınıf 3 (reject) + rastgele saldırı başlangıcı (feat/benign-profile, iterasyon 8). Amaç: iter 7'de bulunan iki kestirmeyi kaldırmak (charter v0.7 changelog (3); anti-drift kural 6). (a) Benign yanıt boyutu sabitti, 1 B fark kusursuz ayırıcıydı. (b) Benign hiç Observe kullanmıyordu, option'ın varlığı etiketti.
(1) PROFILE anlam kazandı (session.sh + session.md), H5 ve RQ5'e bağlı. p1: /time payload sabit 26 B (duyarlılık koşulu). p2: her yanıtta U(16;48) B rastgele ASCII (ANA profil). p3: dolgu, henüz uygulanmadı, seçilirse açık hata. Sunucu uygular; yanıt boyutu isteğin türüne ve gönderene bakmaz. Aralık sonuç görülmeden sabitlendi.
(2) Meşru Observe %10 (H1b, H4 geçerliliği): benign_loop (benign istemci ve A2'nin her iki benign fazı, aynı kod) ile sınıf 2/3 saldırı istekleri OBSERVE_P=0.10 olasılıkla Observe=0 taşır; sınıf 4 %100. Sınıf 2/3 de taşıyor ki Observe'ün YOKLUĞU yeni bir kestirme olmasın. İstek boyutu eşlemesi korunur (time_request option'ı telafi eder). Sunucu bildirim göndermez.
(3) Sınıf 3 ATTACK=reject (H5, RQ5): benign hız ve istek boyutuna eşli; sırayla (i) 9 B ETag, (ii) bilinmeyen kritik option 71. NoSec doğrulaması: iki varyant da 4.02 (p2: 24/24 ve 23/23; p1: 25/25 ve 25/25). 4.02 yanıtı Californium'un tanı metniyle 93/110 B (NoSec), 122/139 B (DTLS); benign 2.05 ise p2'de 65–98 B.
(4) Saldırı başlangıcı (RQ1, eşleştirilmiş karşılaştırma): 30 + SHA-256("ATTACK|PROFILE|REP")[:8 hex] mod 31, yani 30..60 s. MODE hash'e girmez. Yalnız session.sh hesaplar; session JSON ve etiket attack_start_offset_s taşır, pipeline ikisinin tutarlılığını assert eder. Süre 60 s; ardından A2 oturum sonuna kadar benign fazına döner (benign etiket). REP r1..r40.
(5) Pipeline yalnız uyum: token uzunluğu hiçbir öznitelikte yok (ad assert'i + token'ı farklı iki mesajda parse_coap çıktısının aynı kaldığı probe'u; H4). B_observe_present aynı kaldı. SIZEDIAG artık profil ve min/max da yazıyor.
(6) aiocoap 0.4.17'de kaldı. Gözlenen satır sayıları session.md'ye yazıldı.

Kabul ölçütleri (düzenek, skor değil; 18 oturum + 1 tekrar):
K1 tuttu. p2'de benign / A2-benign yanıtı her oturumda örtüşüyor (ör. nosec amp 80.4±9.2 [65..97] / 79.8±9.2 [65..97]; oscore fuzz 92.1±9.9 [76..110] / 90.5±9.3 [76..108]; dtls reject 110.9±11.0 / 111.1±13.3).
K2 tuttu, bir not ile. Yanıt boyutları üç kipte örtüşüyor (nosec 80.7/82.4, oscore 91.6/91.4, dtls 109.1/110.5). İstek boyutları nosec 126.5/127.9 ve dtls 157.4/161.8 (Δ<0.3 sd). OSCORE r1'de saldırı istekleri ort −8.2 B küçüktü (143.3 vs 135.1) ve 46 saldırı isteğinin hiçbiri Observe taşımıyordu (P(0/46 | p=0.1)≈0.008). Çevrimdışı OSCORE protect ve canlı sunucu testi hiçbir varyantın düştüğünü ya da küçüldüğünü göstermedi. r2 tekrarında fark ters yönde çıktı (+6.9 B, Observe 3/50). Hüküm: tek oturum örnekleme gürültüsü, sistematik kanal değil; düzeltme yapılmadı, r1 verisi olduğu gibi tutuldu.
K3 tuttu. Benign Observe oranı %5.5–%11.9 (A2-benign %5.9–%16.0). Fuzzing nosec %10.2; oscore r1 %0 (K2 notu), r2 %6.0. Reject %8.3–%10.4. DTLS'te görünmez.
K4 tuttu (NoSec). Reject saldırı yanıtlarının hepsi 4.02 (p2 47/47, p1 50/50), benign'lerin hepsi 2.05.
K5 tuttu. 19 oturumda tcpdump düşen paket 0. Ofset sınıf başına farklı (p2: amp 49, fuzz 45, reject 57, observe 39; p1: reject 53, observe 58; r2 fuzz 53) ve aynı sınıfın üç kipinde aynı.
K6 tuttu. 7 OSCORE pcap'inde düz metin istek 0.

SAPMA (raporlandı, düzeltilmedi; H5/RQ5 için önemli): OSCORE altında reject varyantları NoSec'ten farklı davranıyor. 9 B ETag'li istek Californium OSCORE katmanında reddediliyor ve KORUMASIZ 4.00 dönüyor: dış kod açık, yanıt 68 B, aiocoap tarafında "No Object-Security option". Bilinmeyen kritik option 71 OSCORE iç katmanında reddedilmiyor ve iç 2.05 (dış 2.04) dönüyor. Yani OSCORE'da sınıf 3'ün yarısı sunucunun kabul ettiği anomaliye dönüşüyor, diğer yarısı da dış katmanda görünür bir hata kodu üretiyor (B-only oscore reject 0.66–0.75'in muhtemel kaynağı). Talimat gereği NoSec'te ikisi de 4.02 aldığından iki varyant da tutuldu.

Gözlenen A-only / B-only / A+B (r1; TEK OTURUM, BULGU DEĞİL):
  amplification  p2  nosec 1.00/1.00/1.00  oscore 1.00/1.00/1.00  dtls 1.00/0.41/1.00
  fuzzing        p2  nosec 0.47/1.00/1.00  oscore 0.60/0.73/0.67  dtls 0.60/0.43/0.62   (r2 oscore 0.69/0.61/0.55)
  reject         p2  nosec 0.88/1.00/1.00  oscore 0.72/0.66/0.72  dtls 0.90/0.43/0.88
  observe        p2  nosec 0.53/0.92/0.90  oscore 0.53/0.98/0.98  dtls 0.52/0.43/0.52
  reject         p1  nosec 1.00/1.00/1.00  oscore 0.81/0.75/0.81  dtls 0.97/0.43/1.00
  observe        p1  nosec 0.83/0.89/0.89  oscore 0.69/0.82/0.90  dtls 0.95/0.42/0.95
Okuma (yalnız düzenek düzeyinde): p2'de iki kestirme kalktı. Observe A-only 1.00/0.90/0.98'den (iter 7) 0.53/0.53/0.52'ye indi ve B-only'nin NoSec/OSCORE'da yüksek, DTLS'te dejenere olması H1b desenini koruyor. Sabit benign yanıtlı p1'de observe A-only yine yüksek (0.83/0.69/0.95): p1 duyarlılık koşulu olarak sızıntıyı gösterir. Reject yanıt boyutu kanalı p2'de de açık (4.02 yanıtı benign aralığının üstünde), H5'in konusu.

Karar 9a: Sınıf 3 üç kipte aynı saldırı (feat/evaluation, iterasyon 9a). Bağlanır: RQ1 (eşleştirilmiş üç kip), H5.
Neden: cf-oscore iç option'ları varsayılan ayarlı UdpDataParser ile çözüyor ve bilinmeyen kritik option'ı reddetmiyordu (iter 8 sapması), oysa RFC 7252 §5.4.1 4.02 ister. ETag (elective) RFC 7252 §5.4.3'e göre geçersiz uzunlukta yok sayılmalı; 4.02'si kütüphaneye özgüydü (charter v0.8 kapsam dışı).
(1) reject yalnız bilinmeyen kritik option 71; ETag varyantı çıkarıldı.
(2) Sunucuda rejectIfUnknownCritical: kaynakların ortak girişinde (rejectIfPlaintext'in yanında), çözülmüş istekte OptionSet.getOthers() içindeki kritik (tek numaralı) option -> 4.02. Kipe bakmıyor. Desteklenen kritik option'lar (Uri-*, OSCORE, Block, If-*, Accept, Proxy-*) OptionSet alanlarında tutulduğu için getOthers()'a düşmüyor ve reddedilmiyor. Tanı metni iter 8 NoSec pcap'inden okundu ve bayt bayt aynı yazıldı: "Unknown critical option 71 is not supported!" (option'sız, Content-Format'sız). NoSec/DTLS'te Californium ayrıştırıcısı isteği zaten reddediyor, denetime hiç gelinmiyor; denetim fiilen yalnız OSCORE'da çalışıyor.
(3) Küçük deneme (her kipte 5 reject + 5 normal, sunucu ağında tcpdump): üç kipte reject 5/5 4.02 + aynı tanı metni, normal 5/5 2.05. OSCORE'da istemci yanıtı ÇÖZDÜ (yani korumalı) ve 4.02 gördü; pcap'te dış kod 2.04 + OSCORE option, normal yanıtlarla aynı. Korumasız hata yanıtı 0. NoSec 4.02 yanıtı 93 B (iter 8 ile aynı).
(4) Saldırı döngüleri tracked_request üzerinden gönderilen / yanıtlanan / hata alan istek sayısını ve hata türünü sayıyor; oturum sonunda tek satır A2_SALDIRI_OZET basılıyor. Trafik değişmedi (aynı çağrılar, yalnız sayım).
(5) Pilot (30 oturum, aynı imaj): reject × 3 kip × {p2,p1} r1 (eskilerin yerine) + 4 sınıf × 3 kip × p2 × {r2,r3}. Fuzzing oscore p2 r2 de yeniden koşuldu. 30/30 rc=0, tcpdump düşen paket 0. Saldırı istek hataları: 29 oturumda 0. amplification oscore p2 r2'de 9000 istekten 1'i NotAProtectedMessage aldı (sunucudan korumasız bir yanıt; 150/sn hızda). Reject'in 12 oturumunda istemcinin gördüğü yanıtların hepsi 4.02 (43-51/oturum). Not: amplification/fuzzing/observe p2 r1 iter 8 imajından geliyor; bu sınıfların trafiği 9a değişikliklerinden etkilenmiyor (fuzzing elective option kullanıyor), ama A2_SALDIRI_OZET satırları yok.
3 tekrar, pilot, bulgu değil; doğrulayıcı analize girmez.

Karar 9b: Değerlendirme hattı (feat/evaluation, iterasyon 9b). 3 TEKRAR, PİLOT, BULGU DEĞİL; doğrulayıcı analize girmez.
(1) Öznitelik grupları makale Tablo 4'e getirildi (RQ3, H1b). pipeline/extract_and_train.py -> extract_features.py (eğitim yok). A = akış (değişmedi). M = CoAP kodu ve tipi (B'den taşındı; M_code, M_type) + DTLS kayıt başlığından yalnız içerik tipi (M_ctype); epoch, sıra no, açık nonce, kayıt uzunluğu okunmuyor. B = yalnız option yapısı; B_payload_len ÇIKARILDI (OSCORE'da şifreli metnin boyutunu taşıyordu, H1b'yi boyuta kaydırırdı). S_ = MID, token, Partial IV, DTLS sıra no, kaynak portu, IP id; YALNIZ saf protokol (H4, RQ4); denetimli protokol S_ görürse assert ile duruyor. Saldırı sınırına bir pencereden yakın A2 pencereleri near_boundary ile işaretleniyor. Pencere uzunluğu FEATURE_WINDOW_S ∈ {1,5,10} (varsayılan 1). Paket düzeyi packets_<id>.csv eşleme denetimi ve K-kontrolleri için yazılıyor. Öznitelikler 42 oturumun pcap'inden yeniden çıkarıldı.
(2) pipeline/evaluate.py (RQ1-4, H1-H5). Hücre = sınıf × kip. Denetimli: leave-one-REP-out (aynı REP üç kipte aynı katta; E4 assert'i). Saf: rastgele katmanlı pencere bölmesi + S_. Ara koşullar: yalnız bölme ve yalnız S_. near_boundary dört koşulda da çıkarılıyor, böylece 2×2 yalnız bölmeyi ve S_'yi değiştiriyor. Modeller RF / LR / MLP (32); ölçekleme Pipeline içinde, yalnız eğitim katında. Metrikler AUROC (ana), PR-AUC, TPR@%1FPR; %95 GA oturum küme bootstrap'ı (1000). Ablasyon A, M, B, A+M, A+B, M+B, A+M+B. LOAO: üç sınıfla eğit, dördüncüyü görülmemiş REP'te sına. Kontroller: oturum içi etiket permütasyonu, tek öznitelik taraması (>0,9), benign istemci vs A2-benign, eşleme denetimi (istek boyutu, yanıt boyutu, istekler arası süre; benign/A2-benign/saldırı; standartlaştırılmış fark; hücre başına ve REP'ler üzerinden). Geçici K1-K6 betiği taşındı (Observe oranı, kodlar, OSCORE düz-metin istek / korumasız yanıt). Tohum tek yerden (--seed, varsayılan 20261223), çıktıya yazılıyor. MLP yakınsama uyarıları sayılıp raporlanıyor (46).
(3) Sürüm sabitleme: pipeline Dockerfile numpy 2.5.5, pandas 3.1.2, scikit-learn 1.10.0, scapy 2.8.0, aiocoap 0.4.17. Compose'a evaluate servisi eklendi.

Kabul ölçütleri (düzenek):
E1 TUTTU. Reject üç kipte 4.02: NoSec pcap'inde saldırı yanıtlarının hepsi 4.02 (47/45/44). OSCORE'da dış kod hep 2.04 + OSCORE option, korumasız yanıt 0; istemcinin çözdüğü kod 4.02 (A2_SALDIRI_OZET). DTLS'te yanıt boyutu sabit 122 B ve istemci 4.02 gördü.
E2 TUTTU. 30 pilot oturumda düşen paket 0. Hata alan istek: 29 oturumda 0. amplification oscore p2 r2'de 1/9000 (NotAProtectedMessage; pcap'te tek korumasız 4.01, 66 B). Muhtemel sebep: 150/sn hızda OSCORE tekrar penceresi reddi (doğrulanmadı).
E3 TUTMADI. Permütasyon: AUROC 0,39–0,56; 12 hücrenin 8'inde GA 0,5'i içermiyor. Benign vs A2-benign: 0,47–0,75; çoğu hücrede GA 0,5'i içermiyor. Teşhis: (a) 3 oturumla küme bootstrap'ında en fazla 10 farklı yeniden örnek var, GA yapay olarak dar; ayrıca leave-one-REP-out permütasyonda şans-altı (0,39) üretebiliyor. (b) Benign/A2-benign ayrımını A_iat_mean ve A_duration taşıyor. 1 s pencerede tipik olarak bir istek ve bir yanıt düştüğünden bunlar istek→yanıt gecikmesini ölçüyor. A2 ile benign istemcinin gecikmesi ~10 ms farklı, yön hücreden hücreye değişiyor, en güçlü amplification'da (0,70–0,74). Bu bir düğüm parmak izi; parametre değiştirilmedi.
E4 TUTTU. Her katta REP ayrıklığı assert'i, LOAO dahil; hiç tetiklenmedi.
E5 TUTTU. Aynı tohumla iki koşu: 8 sonuç dosyası (tsv) bayt bayt aynı ve stdout tabloları aynı.

Gözlenen AUROC (denetimli, RF, A / M+B / A+M+B; 3 tekrar, pilot, bulgu değil):
  amplification  nosec 1.00/1.00/1.00  oscore 1.00/0.56/1.00  dtls 1.00/0.50/1.00
  fuzzing        nosec 0.48/1.00/1.00  oscore 0.60/0.50/0.56  dtls 0.51/0.48/0.50
  reject         nosec 0.99/1.00/1.00  oscore 0.95/0.61/0.97  dtls 0.99/0.49/0.99
  observe        nosec 0.72/0.95/0.95  oscore 0.71/0.95/0.96  dtls 0.61/0.49/0.61
Saf vs denetimli (RF, A+M+B[+S]): fuzzing oscore 0.56 -> 1.00, fuzzing dtls 0.50 -> 0.99, observe dtls 0.61 -> 0.99. Artışı ağırlıkla bölme ile S_'nin birleşimi yapıyor (yalnız bölme ≈ denetimli, yalnız S_ 0,64–0,69). H4 yönünde; bulgu değil.
Okuma (yalnız yön, bulgu değil): H1a deseni (fuzzing NoSec 1.00 -> OSCORE≈DTLS ~0,5) ve H1b deseni (observe M+B NoSec≈OSCORE 0,95 -> DTLS 0,49) görünüyor. H5: reject A şifreleme altında 0,95–0,99 (yanıt boyutu 93/104/122 B sabit). H2: amplification her kipte 1,00.
SAPMALAR: (i) fuzzing × OSCORE'da saldırı isteklerinin dış katmanında Observe/FETCH r1 0/46, r2 0/45, r3 7/45 (birleşik %5,4, beklenen %10; iter 8 r2 3/50). İstemci sayaçları hata göstermiyor (r2: 45 gönderilen / 45 yanıtlanan), yani istekler Observe'süz gidiyor. Sebep bulunamadı, düzeltilmedi. Diğer sınıf/kiplerde oran ~%10. (ii) Yukarıdaki düğüm gecikmesi parmak izi (E3). (iii) Amplification oscore r2'deki tek korumasız 4.01.

Karar 10a: Değerlendirme düzeltmeleri, mevcut pcap/CSV ile, yeni oturum yok (feat/controls, iterasyon 10a). Pilot, bulgu değil.
(1) Ana karşılaştırma aynı düğüm içinde (H1a, H1b, H3, H5; charter v0.9 [D]). Negatif sınıf eğitimde de testte de yalnız A2'nin benign pencereleri. Gerekçe: iter 9 E3'te benign istemcinin istek->yanıt gecikmesi düğümü ele veriyordu ve saldırı pencereleri hep A2'den geliyor. Bütün benign pencerelerle eski hesap "tum_benign" sütununda ikincil olarak duruyor. Saf/denetimli ve LOAO aynı düğümde.
(2) AUROC oturum başına hesaplanıp ortalanıyor; %95 GA oturum AUROC'larının bootstrap'ı (1000). Birleşik (pooled) AUROC ek sütun. PR-AUC ve TPR@%1FPR de oturum başına ortalama.
(3) H3 ölçütü: GA üst sınırı ≤ 0,55. "0,5'i içerir" koşulu kaldırıldı (charter v0.9). Çıktı üst sınırı bilgi olarak yazıyor; 3 oturumda hüküm yazılmıyor.
(4) Permütasyon kontrolü: hücre başına 200 yineleme (LR, aynı düğüm, A+M+B, REP bölmesi), rapor ortalama, sd, %2,5–%97,5. Sonuç (F4): ortalamalar 0,495–0,503, sd 0,041–0,052, %2,5–%97,5 ≈ 0,40–0,60. 12/12 hücrede 0,47–0,53 aralığında.
(5) Teşhis, yalnız rapor (aynı düğüm):
 a) observe A (0,69 / 0,69 / 0,60). NoSec: ilk iki öznitelik A_duration ve A_iat_mean (0,70); medyan 0,73 ms (A2-benign) vs 0,85 ms (saldırı). Kayıt isteğinin sunucuda ilişki kurması yanıtı ~0,1 ms geciktiriyor; boyut öznitelikleri ~0,52. OSCORE: A_bwd_bytes 0,62 (94 vs 96,5 B; Partial IV + Observe baytları), A_size_mean 0,58; gecikme 0,55. DTLS: A_fwd_bytes 0,60 (163 vs 158), A_byte_count 0,59; gecikme ilk 5'te değil. Yani NoSec'te gecikme, OSCORE'da yanıt boyutu, DTLS'te istek boyutu (yönü ters, örneklem gürültüsü olabilir) öne çıkıyor.
 b) reject × oscore M+B 0,63: tek başına hiçbir M/B özniteliği 0,51'i geçmiyor (B_observe_present 0,51, M_code 0,51, B_opt_count 0,50; medyanlar eşit). Sinyal öznitelik birleşiminde; muhtemel kaynak pencere içi paket kompozisyonu (yanıtın komşu pencereye düşmesiyle B_opt_count/M_code ortalaması kayıyor). Doğrulanmadı.
 c) İstek->yanıt gecikmesi, medyan ms (benign istemci / A2-benign / saldırı): amp 0,30-0,48 / 0,71-1,14 / 0,17-0,31; fuzz 0,67-1,07 / 0,75-1,13 / 0,70-1,04; reject 0,68-1,01 / 0,77-1,19 / 0,51-0,99; observe 0,69-1,02 / 0,68-1,16 / 0,82-1,14 (kip aralığı). A2-benign'in kuyruğu uzun (sd 1,4–2,2 ms). Reject saldırısı A2-benign'den hızlı (ret, kaynak işlenmeden dönüyor); observe NoSec'te yavaş.
Gözlenen (RF, oturum ortalaması; aynı düğüm | tum_benign; A / M+B / A+M+B):
  fuzzing oscore 0,68/0,49/0,66 | 0,59/0,52/0,56. fuzzing dtls 0,54/0,50/0,54 | 0,52/0,50/0,50. observe dtls 0,60/0,50/0,59 | 0,61/0,50/0,61. Diğer hücrelerde fark ≤ 0,03. Fuzzing oscore A'nın aynı düğümde yükselmesi (0,59 -> 0,68) not edildi, yorumlanmadı.

Karar 10b: Test yatağı düzeltmeleri ve kontrol oturumları (feat/controls, iterasyon 10b; kod 806a48d, oturumlar bu kodla). 3 TEKRAR, PİLOT, BULGU DEĞİL; doğrulayıcı analize girmez. Sham ve p3 skorları yorumlanmadı; hiçbir parametre skora göre değiştirilmedi.
(1) Sınıf 3 tek işlem yolu (H5, RQ5): sunucunun üç uç noktası da setDataSerializerAndParser(new UdpDataSerializer(), new UdpDataParser()) ile kuruldu. Böylece bilinmeyen kritik option 71 her kipte aynı yerde, rejectIfUnknownCritical'da reddediliyor (iter 9'da NoSec/DTLS'te ayrıştırıcı, OSCORE'da denetim reddediyordu). Sunucu sayacı REJECT_CRIT_COUNT loga basılıyor. Küçük deneme (her kipte 5 reject + 5 normal + 5 fuzzing, p2): üç kipte reject 5/5 4.02 (len=44 metin), normal ve fuzzing 5/5 2.05, sayaç her kipte 5. NoSec 4.02 yanıtı 93 B.
(2) PROFILE=p3 (H5, RQ5: dolgu): /time 2.05 ve 4.02 yükleri kodlamadan önce boşlukla 48 B'a dolduruluyor; /large dolgusuz. Küçük denemede her kipte bütün yanıtlar tek boyut (NoSec 97, OSCORE 108, DTLS 126 B).
(3) ATTACK=sham (negatif kontrol; H3, RQ1/RQ2 yanlış alarm tabanı): saldırı fazında A2 benign_loop koşuyor; zaman çizelgesi ve etiketler saldırılı oturumlarla aynı. Ayrı satır; LOAO'ya girmiyor.
(4) İstemci tohumları (H3 eşleme, tekrarlanabilirlik): RNG = SHA-256("ATTACK|PROFILE|REP|rol")[:16], rol = benign / a2; MODE dahil değil, yani aynı REP'in istek dizisi üç kipte aynı. Oturum JSON'una client_seed_*, git_commit, image_ids, tcpdump_dropped eklendi. Token, MID ve anahtar üretimine dokunulmadı.
(5) testbed/run_matrix.sh: liste dosyası; bitmiş oturum atlanır (data/done_<id>.ok); başarısız oturum bir kez yeniden denenir; her denemeden önce ve sonra compose down. Bitti sayılma ölçütü: etiketler yeni + düşen paket 0 + öznitelik satırı aralıkta (amplification 180–200, diğerleri 155–195).
(6) Pilot: 30 oturum (reject p2 r1–3, reject p3 r1–3, sham p2 r1–3 × 3 kip; reject p1 r1 × 3 kip), DTLS COOKIE=on, commit 806a48d60e20, imajlar coap-server=86d1301cfe5a, capture=5d82fcdaded4, iot-node=c6d3f5f79cb4, pipeline=09f0d485f515. 30/30 ilk denemede bitti, düşen paket 0, satır 165–181. Reject p2 r1–3 aynı oturum adlarıyla yeniden koşuldu; iter 9'daki reject p2 verisinin yerini aldı. p1'de tek REP olduğundan değerlendirme yok. Oturum başına gerçek süre 133–135 s (öznitelik çıkarımı dahil; 30 oturum 65 dk). 10a hattı bütün pilot veriyle yeniden koşuldu (p2: 45 oturum, p3: 9 oturum).

Kabul ölçütleri:
F1 TUTTU. Reject 4.02 üç kipte aynı işlem yolundan: 21 reject oturumunun hepsinde sunucu sayacı = A2'nin gönderdiği = 4.02 alan istek sayısı (ör. p2 r3: 54/54/54 NoSec/OSCORE/DTLS). Aynı REP'te sayı üç kipte aynı (tohum). Sham'de sayaç 0.
F2 TUTTU (filtre düzeltmesiyle). p3'te Observe'süz isteğe verilen /time ve 4.02 yanıtları her kipte tek boyut: NoSec 97, OSCORE 108, DTLS 126 B (r1–r3). evaluate.py'deki F2 kontrolü yanıtın kendi Observe bayrağına bakıyor ve iki değer gösterdi: OSCORE 108/110 (110 = Observe'lü reject isteğine verilen 4.02; kayıt olmadığı için dış Observe yok ama yanıtta Partial IV var; sayı Observe'lü saldırı istekleriyle birebir: 5/3/4) ve DTLS 126/127 (DTLS'te Observe görünmüyor; 127 sayısı aynı REP'teki NoSec Observe kayıt yanıtı sayısıyla birebir: 13/23/17). İstek-yanıt eşleştirerek ayıran denetim karar dışı betikle yapıldı; evaluate.py'deki kontrol değiştirilmedi.
F3 TUTTU. Tohumlu oturumlarda (reject p2, reject p3, sham p2; 9 REP) benign istek boyutu dizisi kipler arasında aynı: DTLS - NoSec farkı her istekte 29 B; OSCORE - NoSec farkı 14 B, Observe isteklerinde 15 B (yalnız ve bütün Observe isteklerinde). Tohumsuz iter 9 oturumlarında (amplification, fuzzing, observe) dizi beklendiği gibi farklı.
F4 TUTTU. 200'lü permütasyon ortalaması p2'de 15/15 hücrede 0,495–0,504 (sham dahil), p3'te 3/3 hücrede 0,499–0,505; sd 0,041–0,052.
F5 TUTTU. Koşucu ikinci oturumun ortasında süreç öldürülerek kesildi (sert öldürme, trap çalışmadı). Yeniden başlatınca kalan konteyner yoktu, bitmiş oturum atlandı ("ATLANDI (bitmis)"), yarım oturum baştan koşuldu, liste sonuna kadar gitti.

Gözlenen AUROC (RF, oturum ortalaması; aynı düğüm | tum_benign; A / M+B / A+M+B). Pilot, bulgu değil, yorum yok:
  reject p2  nosec 0,98/1,00/1,00 | 0,98/1,00/1,00  oscore 0,97/0,57/0,98 | 0,97/0,58/0,98  dtls 0,96/0,50/0,96 | 0,98/0,50/0,98
  reject p3  nosec 0,64/1,00/1,00 | 0,54/1,00/1,00  oscore 0,59/0,59/0,59 | 0,56/0,59/0,59  dtls 0,54/0,50/0,54 | 0,53/0,50/0,53
  sham p2    nosec 0,56/0,52/0,56 | 0,55/0,52/0,56  oscore 0,72/0,51/0,71 | 0,57/0,51/0,58  dtls 0,63/0,50/0,64 | 0,60/0,50/0,61
  Diğer sınıflar 10a ile aynı veri, aynı sayılar.
SAPMALAR: (i) Spec iki commit diyordu; üç commit oldu: 10b kodu oturumlardan önce commit'lendi (806a48d) ki oturum JSON'undaki git_commit temiz olsun; sonuçlar ve bu karar ayrı commit'te. (ii) F2 kontrolünün filtresi yukarıdaki gibi yanıt tarafında; kod değiştirilmedi. (iii) MLP yakınsama uyarısı p2'de 83, p3'te 8. (iv) Reject p2'nin iter 9 verisi yeni oturumlarla değişti; reject p2 sayıları iter 9'unkilerle aynı oturumlardan gelmiyor.

Karar 11.1: Sham teşhisi, mevcut veriyle, yeni oturum yok (feat/warmup-gate). Kural 6 (kestirme testi) ve kural 8 (kapı); H3, H1a, H1b'nin şifreli hücreleri. TEŞHİS, pilot, bulgu değil; ana hatta öznitelik değişikliği yok.
Araç: pipeline/diag_warmup.py (ayrı betik; aynı düğüm, near_boundary dışarıda, leave-one-REP-out, evaluate.py ile aynı RF). Veri: sham p2 ve fuzzing p2, r1–r3, üç kip.
 a) Tek öznitelik (oturum başına AUROC; >0,5 = saldırı penceresinde büyük): sham'de her kipte en uzak öznitelikler A_duration ve A_iat_mean (ikisi aynı, 1 s pencerede istek->yanıt gecikmesi): NoSec 0,39, OSCORE 0,34, DTLS 0,34; medyanlar 0,76/0,69, 1,13/0,98, 1,19/1,04 ms (A2-benign/saldırı penceresi). Boyut öznitelikleri 0,47–0,56. Fuzzing'de aynı desen (0,34–0,45).
 b) Gecikme seyri (medyan ms, 0-20 ... 100-120 s): iki düğümde de düzenli düşüş, ör. sham OSCORE A2 1,24 / 1,12 / 1,06 / 0,95 / 0,90 / 0,84; benign 1,28 ... 0,83. NoSec 0,81 -> 0,61, DTLS 1,29 -> 1,00. İlk dilimde %90 değeri belirgin yüksek (A2 2,7–3,0 ms). Düşüş 30 s'de bitmiyor, oturum sonuna kadar sürüyor. Saldırı fazı (30..60 s başlar, 60 s sürer) ortalamada A2-benign pencerelerinden daha geç olduğundan daha hızlı.
 c) Sham A grubu RF (olduğu gibi / gecikme öznitelikleri çıkarılmış / ilk 30 s çıkarılmış): NoSec 0,56/0,52/0,50; OSCORE 0,72/0,49/0,55; DTLS 0,63/0,52/0,45. Fuzzing OSCORE 0,68/0,63/0,51.
 d) Hedef "pencere ilk yarıda mı" (t<60 s), aynı RF: sham A 0,75 / 0,80 / 0,64 (NoSec/OSCORE/DTLS). Zaman, A grubundan tahmin edilebiliyor.
Sonuç: Teşhis ısınma/zaman kayması adayını DESTEKLİYOR: sham'deki ayrım gecikme özniteliklerinden geliyor, gecikme oturum içi zamanla düşüyor, saldırı fazı zamanla ilişkili. Ek gözlem: kayma ilk 30 s ile sınırlı değil, 120 s boyunca sürüyor; ısınmanın bunu ne kadar gidereceği 11.2'nin kapısında görülecek. Kalıcı bir öznitelik değişikliği yapılmadı.

Karar 11.2a: Oturum öncesi ısınma (feat/warmup-gate). Charter "Isınma [D]"; kural 6 ve 8; H3, H1a, H1b'nin şifreli hücreleri, RQ1. Pilot, bulgu değil.
(1) Gerekçe teşhisten bağımsız: sahadaki sunucu oturumdan saniyeler önce açılmış olmaz. Uygulama: coap_common.warmup.
 - Benign ve A2, kendi bağlamıyla (make_context) art arda 2000 sabit GET /time gönderiyor: beklemesiz, Observe'süz, Uri-Query'siz. Kipe ve ATTACK'a bakmıyor; bütün sınıf, kip ve profillerde aynı.
 - Uygulama RNG'sinden hiç çekmiyor; tohumlu istek dizisi kaymıyor.
 - Aynı bağlam oturumda sürüyor: tek DTLS oturumu, OSCORE sayacı kaldığı yerden.
 - Her düğüm bitince /data/warm_<id>_<rol>.ok yazıyor. capture iki işareti görünce 1 s bekleyip start_ts'i yazıyor; iki düğüm de oturum dosyasını görünce oturum döngüsüne giriyor.
 - A2 bağlamını artık oturumdan önce kuruyor; DTLS el sıkışması oturum dışına çıktı. Benign istemci artık oturum saatini bekliyor; eskiden saatten önce başlıyordu. benign-client'a ./data bağlandı.
 - Isınma paketleri pcap'te t<0'da kalıyor; extract_features T0 <= ts < T1 dışını zaten almıyor.
(2) Küçük deneme, her kipte 1 sham (p2 r1):
 - İlk koşuda hata bulundu: start_ts tam saniyeye aşağı yuvarlandığı için OSCORE ve DTLS'te ısınmanın son ~250 isteği t>=0'a düşüyordu (OSCORE oturumunda düğüm başına 98 yerine ~355 istek). Düzeltme: işaretlerden sonra 1 s bekleme (capture.sh). Deneme yeniden koşuldu; ilk koşunun logları matrix_logs/trial1'de.
 - Düzeltilmiş koşu: 3/3 oturum ilk denemede bitti, düşen paket 0. Isınma düğüm başına 2000 istek, 1,0–2,2 s, hata 0; hepsi t<0'da (DTLS'te 2000 + 5 el sıkışma datagramı).
 - Oturum içinde düğüm başına 98 istek; iter 10'la aynı.
 - DTLS: düğüm başına 1 el sıkışma (2 ClientHello, cookie), ısınma sırasında; oturum içinde el sıkışma yok.
 - OSCORE düz metin 0 (4196 istek korumalı).
 - Gecikme seyri (medyan ms, 0-20 ... 100-120 s, A2): NoSec 0,34 / 0,35 / 0,35 / 0,33 / 0,33 / 0,32; OSCORE 0,61 / 0,50 / 0,51 / 0,47 / 0,46 / 0,47; DTLS 0,60 / 0,50 / 0,46 / 0,49 / 0,54 / 0,45. Iter 10'da NoSec 0,81 -> 0,61, OSCORE 1,24 -> 0,84 idi.
 - F3: DTLS - NoSec 29 B sabit; OSCORE - NoSec 15 B, Observe isteğinde 16 B. Iter 10'da 14/15 idi: ısınmadan sonra Partial IV 255'i geçip 2 bayt oldu; iki düğümde de sabit.
 - Benign ve A2 tam istek dizisi iter 10'daki aynı REP ile bayt bayt aynı; RNG kaymadı.
 - Yanıt boyutu p2 dağılımında (sunucu değişmedi).
(3) Kapı öncesi iter 10'un sham dosyaları data/archive_i10'a kopyalandı; done işaretleri ve logları taşındı.

Karar 11.2b: Kapı, sham p2 r1–r10 × 3 kip, ısınmalı (feat/warmup-gate). Kural 8 (kapı), kural 6; H3, H1a, H1b'nin şifreli hücreleri, RQ1. Pilot, bulgu değil.
Ölçüt (spec'te sabit, sonuç görüldükten sonra değiştirilmedi): aynı düğüm, RF, A ve A+M+B için üç kipin her birinde oturum ortalaması AUROC 0,44–0,56.
Koşu:
 - 30 oturum (r1–r3 ısınmayla yeniden), commit dcf462eb7c09.
 - İmajlar: coap-server=86d1301cfe5a, capture=9d075484a059, iot-node=45fff6bcb1c1, pipeline=bf7348165ad6.
 - 30/30 ilk denemede bitti, düşen paket 0, satır 167–178; oturum başına 138–139 s, 30 oturum 70 dk.
Araç: pipeline/gate_sham.py (leave-one-REP-out, evaluate.py ile aynı RF ve tohum; %95 GA oturum bootstrap, 1000).
Kapı tablosu (ortalama [GA]; A / M+B / A+M+B):
  nosec  0,539 [0,508–0,571] / 0,503 [0,485–0,519] / 0,554 [0,520–0,587]
  oscore 0,584 [0,559–0,611] / 0,504 [0,487–0,517] / 0,618 [0,590–0,644]
  dtls   0,474 [0,440–0,503] / 0,500 [0,500–0,500] / 0,470 [0,434–0,502]
Oturum başına AUROC (r1..r10):
  nosec  A      0,488 0,529 0,615 0,594 0,532 0,549 0,512 0,511 0,611 0,453
  nosec  A+M+B  0,512 0,549 0,631 0,608 0,513 0,597 0,538 0,525 0,607 0,456
  oscore A      0,625 0,584 0,649 0,575 0,541 0,533 0,554 0,651 0,592 0,539
  oscore A+M+B  0,625 0,620 0,672 0,668 0,588 0,578 0,606 0,674 0,631 0,519
  dtls   A      0,524 0,522 0,502 0,510 0,497 0,354 0,443 0,447 0,513 0,424
  dtls   A+M+B  0,518 0,522 0,502 0,503 0,481 0,367 0,424 0,427 0,542 0,414
  (M+B: nosec 0,440–0,533, oscore 0,441–0,530, dtls hepsi 0,500.)
KAPI GEÇMEDİ: 4/6 hücre aralıkta; OSCORE A (0,584) ve A+M+B (0,618) dışarıda. Spec gereği DUR: 11.3'e başlanmadı. Aralık genişletilmedi, oturum eklenmedi, öznitelik çıkarılmadı.
11.1a–d yeni veriyle (sham p2 r1–r10; fuzzing verisi ısınmasız olduğundan dahil değil). Araç diag_warmup.py.
 a) En uzak tek öznitelik yine A_iat_mean ve A_duration (aynı değer): NoSec 0,42, OSCORE 0,37, DTLS 0,44 (iter 10: 0,39/0,34/0,34). Medyan (A2-benign/saldırı) 0,353/0,332, 0,552/0,495, 0,560/0,545 ms. Boyut öznitelikleri 0,47–0,53.
 b) Gecikme seyri (medyan ms, A2, 0-20 ... 100-120 s): NoSec 0,37 / 0,35 / 0,34 / 0,33 / 0,32 / 0,33; OSCORE 0,63 / 0,53 / 0,49 / 0,49 / 0,49 / 0,46; DTLS 0,59 / 0,55 / 0,52 / 0,54 / 0,54 / 0,53. Benign aynı seyirde. İlk dilimde %90 değeri OSCORE'da 0,94 ms (iter 10'da 2,7–3,0 ms).
 c) A grubu RF (olduğu gibi / gecikme çıkarılmış / ilk 30 s çıkarılmış): NoSec 0,54/0,49/0,48; OSCORE 0,58/0,50/0,49; DTLS 0,47/0,48/0,49.
 d) "İlk yarı" tahmini: A 0,57 / 0,66 / 0,52; A+M+B 0,58 / 0,70 / 0,51 (NoSec/OSCORE/DTLS). Iter 10'da A 0,75/0,80/0,64.
Okuma (teşhis, bulgu değil):
 - Isınma kaymayı küçülttü ama OSCORE'da bitirmedi. OSCORE'da gecikme 120 s boyunca yaklaşık 0,63'ten 0,46 ms'ye iniyor; ayrım gecikme öznitelikleri çıkarılınca (0,50) ve ilk 30 s çıkarılınca (0,49) kayboluyor.
 - OSCORE A+M+B'nin A'dan yüksek olması (0,618 > 0,584, M+B tek başına 0,504) ve "ilk yarı" tahmininin A+M+B ile artması (0,66 -> 0,70) açıklanmadı.
Değişiklik: pipeline/gate_sham.py eklendi ve Dockerfile'a girdi. Ana hatta kod veya öznitelik değişikliği yok. Sonuçlar data/results/i11_gate ve i11_diag_post'ta (commit edilmez).

Karar 12.1: Bloklu çizelge (feat/block-schedule). Kural 6 (kestirme testi: oturum içi zaman); H1a, H1b, H3, H5, RQ1. Charter v0.11 "Zaman çizelgesi [D]". Pilot, bulgu değil. Kapı 1'in geçmediği kayıt (11.2b) yerinde kalır.
Gerekçe: Kapı 1'de etiket zamanla ilişkiliydi. Gecikme oturum boyunca düşüyor, tek saldırı bloğu ortalamada geç geliyordu. Kaymanın kaynağı kovalanmadı; etiket zamandan bağımsız yapıldı.
(1) Çizelge, yalnız session.sh'ta:
 - 120 s = 10 s'lik 12 blok = 3 dörtlü. Dörtlü i, SHA-256("ATTACK|PROFILE|REP")'in ilk baytının i. biti 0 ise B-S-S-B, 1 ise S-B-B-S.
 - MODE girmez; toplam saldırı 60 s.
 - BLOCK_S=10 sabit; BLOCK_PATTERN türetilir; farklı verilirse ya da ATTACK_START_OFFSET_S verilirse hata. ATTACK_START_OFFSET_S kalktı.
 - Session JSON'a block_s ve block_pattern yazılıyor.
(2) A2, sınıf 2, 3, 4 ve sham: tek istek döngüsü (coap_common.a2_single_loop), oturum başından sona.
 - Her istekte üreteçten aynı sırada üç çekim: Observe kararı, hedef boyut, aralık. benign_loop'la aynı sıra.
 - Blok, gönderim anında bakılıp yalnız option'ları seçer: S'de sınıf içeriği, B'de benign içerik. Sınıf 4 Observe kararını yine çeker, S'de kullanmaz.
 - Sınırda başlatma, durdurma, aralık kırpma ya da bekleme yok.
 - Zaman aşımı iki blokta 10 s (eskiden saldırıda 5 s).
(3) Sınıf 1: S koşularında bugünkü sel (150/s), B koşularında benign_loop. Bitişik S'ler tek koşu.
(4) Etiket ve pencere:
 - Etiket dosyası oturum başında yazılıyor; S koşusu başına bir kayıt (planlanan aralık, bitişik S'ler tek aralık).
 - extract_features: A2 isteği gönderildiği bloğun etiketini alır; yanıt kendi isteğinin etiketini alır (aynı akışta kendinden önceki son A2 isteği). Pencere bu paketlerden etiketlenir.
 - near_boundary: her etiket sınırının iki yanındaki A2 penceresi.
 - Etiket aralıkları desenle tutarsızsa çıkarım durur. Paket CSV'sine block sütunu eklendi.
 - Pencere 1 s'ye sabit (FEATURE_WINDOW_S ve evaluate --window 5/10 kaldırıldı).
(5) evaluate.py ve gate_sham.py: ikincil "blok" ölçümü. Aynı 1 s skorlarının 10 s'lik blok ortalaması üzerinden oturum başına AUROC; yalnız rapor, kapıya girmez.
(6) Isınma 11.2a'daki gibi.
(7) Küçük deneme: 5 sınıf × 3 kip × r1 = 15 oturum.
 - Commit 9c620bc00dd2; imajlar coap-server=5b374f8fe159, capture=1484b024475d, iot-node=dcf6c4c1d225.
 - Iter 12 öncesi bütün oturum dosyaları, done işaretleri ve loglar data/archive_pre12'ye taşındı.
 Sonuçlar:
 - Koşu: 15/15 ilk denemede bitti; düşen paket 0; satır 169–192; oturum başına 137–142 s.
 - Etiket ve paket uyumu: A2 isteklerinde paket etiketi ile blok türü 15 oturumun hepsinde birebir (hata 0). NoSec'te S istekleri anomaliyi %100 taşıyor: fuzzing 48/48, reject 41/41, observe 44/44, amplification 9000/9000 NON. B istekleri hiç taşımıyor; observe'ün B'deki 3/47'si meşru %10 Observe.
 - DTLS: düğüm başına 1 el sıkışma (2 ClientHello, cookie), ısınmada.
 - OSCORE düz metin 0.
 - near_boundary: her oturumda kurala göre beklenen sayıyla birebir (sınır 6–7; A2'de 7–13 pencere).
 - İstek hızı ve istekler arası süre (S/B; istek/s, s):

   | sınıf | hız S / B (istek/s) | istekler arası S / B (s) |
   |---|---|---|
   | sham | 0,82 / 0,75 | 1,22 / 1,33 |
   | fuzzing | 0,80 / 0,77 | 1,25 / 1,33 |
   | reject | 0,68 / 0,83 | 1,45 / 1,22 |
   | observe | 0,73 / 0,78 | 1,32 / 1,26 |

   Farkların işareti sınıftan sınıfa değişiyor. Çekimler bloktan bağımsız tek akıştan geliyor, S/B farkı yalnız çekimlerin hangi bloğa düştüğü (blok başına ~45 istek, ortalamanın SH'si ~0,065 s).
 - F3: benign istemci DTLS - NoSec 29 B sabit, OSCORE - NoSec 15 B (Observe'de 16). A2 dizisi de kipler arasında sabit farkla aynı. İstisna fuzzing A2 DTLS - NoSec: 94 isteğin hepsinde 30 B; sabit, dizi aynı, açıklanmadı.
 - Sham r1'in benign ve A2 istek boyutu dizisi iter 11'deki aynı REP ile bayt bayt aynı (98/98, NoSec ve OSCORE). Tek akış eski A2 çekim dizisini koruyor.
 Küçük deneme TUTTU.

Karar 12.2: Kapı 2, sham p2 r1–r20 × 3 kip, bloklu çizelge + ısınma (feat/block-schedule). Kural 8, kural 6; H3, H1a, H1b'nin şifreli hücreleri, RQ1. Pilot, bulgu değil.
Ölçüt (spec'te sabit, değiştirilmedi): aynı düğüm, RF, A ve A+M+B için üç kipin her birinde oturum ortalaması AUROC 0,44–0,56. Aralık kapı 1 ile aynı. Oturum 20: 10 oturumda bir hücre şans eseri ~%8 dışarı düşüyordu.
Koşu:
 - 60 oturum, commit 1d3f272b6cec.
 - İmajlar: coap-server=5b374f8fe159, capture=1484b024475d, iot-node=dcf6c4c1d225, pipeline=5a9d4894a947. Pipeline imajı koşudan önce kuruldu, koşu boyunca değişmedi.
 - Koşudan önce küçük denemenin dosyaları, logları ve done işaretleri data/archive_trial12'ye taşındı; listede ATLANDI yok.
 - 60/60 ilk denemede bitti, düşen paket 0, satır 167–182; oturum başına 137–139 s, 60 oturum 2 sa 19 dk.
Kapı tablosu (ortalama [%95 GA] | blok düzeyi; A / M+B / A+M+B):
  nosec  0,504 [0,469–0,541] | 0,473   0,496 [0,484–0,509] | 0,462   0,514 [0,482–0,548] | 0,499
  oscore 0,497 [0,476–0,514] | 0,475   0,510 [0,497–0,524] | 0,540   0,504 [0,481–0,524] | 0,491
  dtls   0,490 [0,464–0,515] | 0,490   0,500 [0,500–0,500] | 0,500   0,488 [0,462–0,511] | 0,474
Oturum başına AUROC (pencere, r1..r20):
  nosec  A      0,637 0,525 0,420 0,556 0,600 0,442 0,471 0,598 0,541 0,490 0,534 0,459 0,496 0,689 0,474 0,502 0,401 0,336 0,521 0,392
  nosec  A+M+B  0,586 0,501 0,447 0,536 0,638 0,462 0,446 0,598 0,550 0,498 0,525 0,481 0,551 0,689 0,518 0,517 0,424 0,356 0,546 0,398
  oscore A      0,550 0,488 0,469 0,510 0,551 0,479 0,492 0,558 0,422 0,543 0,402 0,467 0,540 0,506 0,545 0,481 0,477 0,434 0,510 0,504
  oscore A+M+B  0,624 0,462 0,502 0,494 0,541 0,477 0,478 0,541 0,445 0,514 0,398 0,495 0,557 0,510 0,587 0,492 0,490 0,438 0,513 0,512
  dtls   A      0,432 0,410 0,474 0,549 0,524 0,511 0,482 0,577 0,384 0,521 0,475 0,464 0,524 0,403 0,537 0,565 0,553 0,450 0,405 0,559
  dtls   A+M+B  0,424 0,384 0,507 0,560 0,505 0,509 0,523 0,563 0,400 0,524 0,460 0,484 0,506 0,405 0,531 0,552 0,524 0,411 0,423 0,560
  Blok düzeyi ve M+B oturum değerleri data/results/i12_gate/gate_sessions.tsv'de (commit edilmez).
KAPI 2 GEÇTİ: 6/6 hücre aralıkta. 12.3'e geçildi.
Teşhis (diag_warmup.py, aynı 60 oturum):
 - Tek öznitelik: A_iat_mean ve A_duration NoSec 0,505, OSCORE 0,507, DTLS 0,502 (kapı 1'de 0,42/0,37/0,44). En uzak öznitelikler boyut öznitelikleri, 0,52–0,54.
 - Gecikme seyri (medyan ms, A2, 0-20 ... 100-120 s): NoSec 0,37 → 0,33; OSCORE 0,64 → 0,50; DTLS 0,61 → 0,57. Benign aynı. Kayma sürüyor.
 - A grubu RF (olduğu gibi / gecikme çıkarılmış / ilk 30 s çıkarılmış): NoSec 0,51/0,53/0,51; OSCORE 0,49/0,51/0,48; DTLS 0,49/0,51/0,47.
 - "İlk yarı" tahmini, A (A+M+B): NoSec 0,57 (0,58), OSCORE 0,60 (0,63), DTLS 0,55 (0,55). Zaman hâlâ tahmin edilebiliyor ama etiketle ilişkisi kalmadı.
SAPMA: Blok düzeyi ölçümünde bir hata kapı sonucu görüldükten sonra düzeltildi.
 - Eşit skorların (ör. DTLS M+B, sabit öznitelik) blok ortalaması, ortalamaya giren pencere sayısına göre son bitte farklılaşıyordu. Bu sahte sıralama üretiyordu: DTLS M+B pencere 0,500, blok 0,25–0,75.
 - Blok ortalaması 9 haneye yuvarlandı (evaluate.py, gate_sham.py) ve kapı yeniden hesaplandı. Pencere düzeyi değerler ve kapı kararı değişmedi; blok değerleri en çok 0,012 kaydı.
 - Blok ölçümü yalnız rapor, kapıya girmez.

Karar 12.3a: Sınıf 2 daraltma ve libcoap istemcisi (feat/block-schedule). N1, H1a, H3, kural 7 (iki yığında aynı saldırı). Pilot, bulgu değil.
(1) Sınıf 2'nin tekrar içeren varyantları 1 ve 4 çıkarıldı; 0, 2, 3 kaldı (FUZZ_KINDS, i. S isteği -> [0,2,3][i%3]).
 - Gerekçe skor değil, libcoap kısıtı: OSCORE'da tekrarlanan Content-Format gönderilemiyor (spike 11a).
(2) libcoap 4.3.5b istemcisi (client/libcoap_client.c), düğüm imajının içinde. STACK=aiocoap|libcoap; benign ve A2 aynı yığını, aynı sunucuyu kullanır.
 - SESSION_ID'ye yığın yalnız libcoap'ta eklenir (<sınıf>_<kip>_libcoap_<profil>_<rep>). libcoap yalnız fuzzing ve reject için; başkası verilirse session.sh durur.
 - Tohum ve blok deseni yığından bağımsız: aynı REP iki yığında aynı istek dizisi ve aynı çizelge.
 - Rastgelelik C'de yok. libcoap_node.py coap_common'un üretecini aynı tohumla kurar ve aiocoap döngüsünün çekimlerini aynı sırayla yapar (Observe kararı, hedef boyut, aralık). Satırları çizelge dosyasına yazar; C istemcisi oynatır.
 - Blok, gönderim anında ortamdan (BLOCK_PATTERN, BLOCK_S) bakılır ve yalnız içeriği seçer; aiocoap'la aynı tek akış.
 - Dolgu: hedef CoAP mesaj uzunluğu = 4 + 2 (aiocoap token) + aiocoap hedef option uzunluğu. C istemcisi tek Uri-Query dolgusunu kendi token uzunluğuna göre hesaplar. Uri-Host eklenmedi, token uzunluğu değiştirilmedi.
 - Isınma aynı: 2000 GET /time, beklemesiz. Isınmada hata olursa istemci durur (oturum yeniden denenir).
 - Oturum bitince (t >= 121 s) libcoap oturumu kapatılır; DTLS close_notify oturum penceresi dışında. extract_features DTLS alert kayıtlarını (içerik tipi 21) özniteliğe almaz.
 - Anahtarlar /run/secrets'tan.
 - Etiket dosyasını libcoap A2'sinde libcoap_node.py yazar (coap_common.write_labels, aiocoap'la ortak).
(3) evaluate.py:
 - --stack: ana tablolar tek yığın (varsayılan aiocoap).
 - capraz_yigin tablosu: aiocoap ile eğit, libcoap'ta sına ve tersi; aynı düğüm, RF, REP'ler ayrık, sınanan yığının kendi içindeki değeri yanında.
 - F2 kontrolü istek-yanıt eşleşmeli (iter 10 sapma ii): yanıt, aynı kaynaktan kendinden önceki son isteğe eşlenir ve isteğin Observe bayrağına göre süzülür. DTLS'te bayrak aynı (sınıf, REP, yığın, kaynak) NoSec oturumunun aynı sıradaki isteğinden alınır.
(4) Küçük deneme: {fuzzing, reject} × 3 kip × {libcoap, aiocoap}, p2 r1, 12 oturum, commit 82f3e51.
 - Spec 5'er istek diyordu. Tam oturum koşuldu, karşılaştırma için aynı REP'in aiocoap oturumları dahil. Bu 12 oturum pilotun r1 yarısı.
 Sonuçlar:
 - Koşu: 12/12 ilk denemede bitti, düşen paket 0, satır 170–179, oturum başına 136–143 s.
 - Yanıt kodları: libcoap A2'nin S istekleri fuzzing'de 2.05 (51/51, 51/51, 48/48), reject'te 4.02 (42/42 üç kipte). NoSec telde aynı: libcoap 2.05:51 ve 4.02:42; aiocoap 2.05:47 ve 4.02:42.
 - OSCORE düz metin 0 (iki yığın).
 - DTLS: sunucu iki yığında 0xC0A8 (TLS_PSK_WITH_AES_128_CCM_8) seçti. libcoap düğüm başına 3–4 ClientHello (aiocoap 2); el sıkışma ısınmada, oturumda yok. libcoap close_notify 4 kayıt, hepsi oturum dışında.
 - libcoap token uzunluğu oturumda hep 2 B (2000 ısınma isteğinden sonra; spike'ta 20 istekte 1 B idi). Dolgu bunu karşılıyor.
 - İstek boyutu dizisi (oturum içi, libcoap vs aiocoap, aynı REP): 6 hücrenin 5'inde benign ve A2 bayt bayt aynı. Örnekler: fuzzing NoSec 100/100 ve 94/94; reject DTLS 96/96 ve 90/90.
 - İstisna fuzzing OSCORE A2: 23/94. Sebep aiocoap'ta. aiocoap'ın token sayacı rastgele 2 baytlık bir değerden başlıyor (genel random, bizim üretecimiz değil) ve 0xFFFF'i geçince 3 bayta çıkıyor. Bu oturumda A2'nin 24. isteğinde (t=30,9 s, token ffff -> 010000) çıktı; aiocoap isteği oturumun geri kalanında 1 B büyük. libcoap hedefi 2 B aiocoap token'ına göre tutturuyor (ilk 23 istek aynı).
 - Aynı olgu kapı 2'nin aiocoap verisinde 120 düğüm-oturumunun 2'sinde var (sham OSCORE r4 ve r7, benign düğüm; DTLS'te görünmez).
 Değerlendirme: libcoap istemcisi hedef boyutu tutturuyor; tek fark aiocoap'ın kendi token sıçraması, libcoap'ın değil. Küçük deneme TUTTU sayıldı ve pilota geçildi.
SAPMALAR:
 - (i) OpenSSL: düğüm tabanı (python:3.12-slim, trixie) OpenSSL 3.5 ile libcoap DTLS el sıkışması kurulamadı (SSL_connect hatası; duman testi, veri kümesine girmedi). libcoap spike'taki gibi bookworm'da derlendi; OpenSSL 3.0.22 statik bağlandı (ldd'de libssl yok; /app/libcoap.version).
 - (ii) Küçük deneme 5 istek yerine tam oturum.
 - (iii) aiocoap token sıçraması (yukarıda) önceden de vardı. Boyuta 1 B olarak giriyor, token uzunluğu öznitelik değil; bloklu çizelgede etiketle ilişkisi yok. Düzeltilmedi, raporlanıyor.

Karar 12.3b: Çapraz-yığın pilotu (feat/block-schedule). N1, H1a, H3, H5, kural 7. PİLOT, BULGU DEĞİL; 2 REP, yorum yok.
Koşu:
 - {fuzzing, reject} × 3 kip × {aiocoap, libcoap} × p2 × r1–r2 = 24 oturum. r1 yarısı küçük denemeden (12.3a); r2 commit 82f3e51291b2.
 - 24/24 ilk denemede bitti, düşen paket 0, satır 167–183, oturum başına 136–143 s.
 - r2'de istek boyutu dizisi 6 hücrenin 6'sında iki yığında bayt bayt aynı (benign ve A2). Yanıt kodları: libcoap S fuzzing 2.05, reject 4.02. OSCORE düz metin 0. DTLS 0xC0A8; close_notify oturum dışı.
evaluate.py (--stack aiocoap ana tablolar; sham r1–r20 dahil, fuzzing/reject r1–r2):
Çapraz yığın (aynı düğüm, RF, oturum-başı ortalama; çapraz | sınanan yığının kendi içi; A / M+B / A+M+B):
  fuzzing nosec  aio->lib 0,55|0,71  1,00|1,00  1,00|1,00   lib->aio 0,66|0,81  1,00|1,00  1,00|1,00
  fuzzing oscore aio->lib 0,61|0,62  0,52|0,52  0,62|0,64   lib->aio 0,62|0,70  0,52|0,52  0,63|0,71
  fuzzing dtls   aio->lib 0,72|0,70  0,50|0,50  0,71|0,68   lib->aio 0,68|0,73  0,50|0,50  0,68|0,74
  reject  nosec  aio->lib 0,94|0,96  1,00|1,00  1,00|1,00   lib->aio 0,95|0,98  1,00|1,00  1,00|1,00
  reject  oscore aio->lib 0,97|0,94  0,50|0,53  0,97|0,94   lib->aio 0,94|0,96  0,49|0,55  0,94|0,96
  reject  dtls   aio->lib 0,96|0,96  0,50|0,50  0,97|0,96   lib->aio 0,93|0,96  0,50|0,50  0,93|0,97
Ana tablo, aiocoap, aynı düğüm, RF (A / M+B / A+M+B; blok düzeyi parantezde):
  fuzzing nosec 0,81/1,00/1,00 (1,00/1,00/1,00); oscore 0,70/0,52/0,71 (0,92/0,58/0,89); dtls 0,73/0,50/0,74 (0,92/0,50/0,92)
  reject nosec 0,98/1,00/1,00; oscore 0,96/0,55/0,96; dtls 0,96/0,50/0,97 (blok A 1,00)
  sham (20 REP) nosec 0,51/0,50/0,51; oscore 0,49/0,51/0,50; dtls 0,49/0,50/0,49
Gözlem (teşhis, yorum değil): istek->yanıt gecikmesi (medyan ms; A2-benign / saldırı):
 - fuzzing: NoSec 0,34/0,46, OSCORE 0,53/0,64, DTLS 0,58/0,72.
 - reject: 0,34/0,44, 0,52/0,62, 0,57/0,70.
 - sham: fark yok (0,34/0,35, 0,52/0,53, 0,58/0,58).
 - Sunucu bilinmeyen option'lı istekleri ~0,1 ms geç yanıtlıyor. Fuzzing'in şifreli kiplerdeki A değerleri (0,70–0,73) zaman kestirmesi değil, sunucu işleme süresi farkı olabilir. İstek boyutu eşli (fuzzing DTLS istek 158,3 / 159,1 B, d=+0,05). Doğrulayıcı koşu olmadan hüküm yok.
F2 (istek-yanıt eşlemeli): eşleşmeyen yanıt 0 (9 hücre). p2'de Observe'süz isteğe verilen yanıtlar beklendiği gibi dağınık (33–34 farklı boy). p3 bu pilotta yok, tek-boy denetimi koşulmadı.
SAPMA:
 - evaluate.py'nin blok ölçümü tum_benign negatifinde aynı 10 s'deki benign istemci ve A2 pencerelerini tek bloğa topluyordu ("blok içinde karışık etiket" ile durdu). Blok artık (oturum, kaynak, 10 s); kapı betiği yalnız A2 kullandığından etkilenmedi.
 - MLP yakınsama uyarısı 116.

Karar 13.1: Yanıt süresi teşhisi, iter 12 verisiyle, yeni oturum yok (feat/response-time). H3, H1a, RQ3; kural 6. Pilot, bulgu değil (fuzzing, reject; aiocoap, p2, r1–r2). Charter v0.12 açık görev 1.
Araç:
 - evaluate.py'de kalıcı ablasyon satırları: A_zaman = A_duration, A_iat_mean, A_iat_std; A_boyut = kalan 10 A özniteliği (sayı, boyut, yön); ayrıca A_boyut+M+B. Öznitelik eklenmedi, çıkarılmadı.
 - pipeline/diag_latency.py (kalıcı): (a) alt gruplar, (b) S - B gecikme farkı, (c) gözlemci uzaklığı (--jitter-sd, --jitter-mode).
a) RF, aynı düğüm, oturum ortalaması AUROC (A_boyut / A_zaman / A / M+B / A_boyut+M+B / A+M+B):
  fuzzing nosec  0,51 / 0,87 / 0,81 / 1,00 / 1,00 / 1,00
  fuzzing oscore 0,43 / 0,69 / 0,70 / 0,52 / 0,42 / 0,71
  fuzzing dtls   0,58 / 0,72 / 0,73 / 0,50 / 0,59 / 0,74
  reject  nosec  0,96 / 0,79 / 0,98 / 1,00 / 1,00 / 1,00
  reject  oscore 0,94 / 0,64 / 0,96 / 0,55 / 0,94 / 0,96
  reject  dtls   0,97 / 0,69 / 0,96 / 0,50 / 0,96 / 0,97
b) S - B gecikme farkı (ms; oturum medyanı, 2 oturum): bütün oturum | 1., 2., 3. üçte bir:
  fuzzing nosec 0,121 | 0,155 0,119 0,083   oscore 0,128 | 0,132 0,099 0,106   dtls 0,138 | 0,175 0,111 0,158
  reject  nosec 0,107 | 0,197 0,120 0,066   oscore 0,117 | 0,168 0,105 0,087   dtls 0,131 | 0,198 0,136 0,097
  S'nin üçte biri aynı dönemin B üçte biriyle karşılaştırıldı (gecikme oturum boyunca kayıyor). Son üçte bir 6/6 hücrede ilkinden küçük; tek yönlü düşüş 4/6 hücrede. Soğuk yol adayını destekler, kanıtlamaz; fark oturum sonunda sıfırlanmıyor.
c) Gözlemci uzaklığı, A, 10 yineleme (sd 0 / 0,1 / 0,5 / 1 / 5 ms):
  kirp (spec: eklenen gecikme = max(0, N(0,sd)); yanıtların yarısı hiç gecikmez):
   fuzzing nosec 0,81 0,72 0,66 0,66 0,64   oscore 0,71 0,67 0,58 0,56 0,59   dtls 0,73 0,71 0,64 0,65 0,61
   reject  0,98–0,97 (nosec), 0,95–0,94 (oscore), 0,96–0,97 (dtls): değişmiyor
  net (ek: gecikme + N(0,sd), sonuç >= 0; bütün yanıtlar etkilenir):
   fuzzing nosec 0,81 0,62 0,52 0,52 0,49   oscore 0,71 0,59 0,45 0,44 0,45   dtls 0,73 0,69 0,59 0,60 0,57
  sd=0 bütün oturumlarda öznitelik CSV'sini yeniden üretiyor (betikte assert).
Okuma (teşhis): fuzzing'in şifreli kiplerdeki A değeri süre özniteliklerinden geliyor. Reject'in A değeri boyuttan geliyor ve gözlemci gürültüsünden etkilenmiyor.
SAPMA: (i) "kirp" yorumunda yanıtların yarısı gürültü almadığı için sinyalin sönüşü olduğundan az görünür; "net" bu yüzden eklendi. (ii) evaluate.py süreç düzeyinde paralelleştirildi (>10 dk -> 2,6 dk); iter 12 verisinde 12 tablonun 12'si eski çıktıyla bayt bayt aynı.

Karar 13.2: Simetrik ısınma (feat/response-time). H3, H1a, H1b, RQ1, RQ3; kural 6 (kestirme testi), kural 7 (iki yığında aynı); charter v0.12 "Isınma [D]", açık görev 1. PİLOT, BULGU DEĞİL.
Uygulama:
 - Düğüm başına 4 x 1000 istek: normal, fuzzing (üç varyant sırayla), reject (option 71), Observe=0. Karışık sırada, beklemesiz, hepsi Uri-Query dolgulu.
 - Plan (sıra, boyut) sabit tohumlu AYRI bir üreteçten (SHA-256("ISINMA")): iki düğümde, bütün sınıf, kip, profil, REP ve yığınlarda aynı. Uygulama RNG'sinden çekim yok; F3 korunuyor.
 - Saldırı option'ları coap_common.py'ye taşındı; A2 ve ısınma aynı işlevi kullanıyor. libcoap istemcisi aynı planı dosyadan okuyor; beklenen kod (2.05 / reject'te 4.02) gelmezse oturum başlamaz.
 - Kapsam dışı bırakılan yol: hacimsel saldırının /large kaynağı ısınmada yok (spec dört tür sayıyor; H2 pozitif kontrol).
 - Isınmanın Observe kayıtları sunucuda kalıyor (oturum başında 2000). Kaldırma (Observe=1) GEREKMEDİ: oturumda istenmemiş bildirim 0, 2.05 alan Observe isteklerinin yanıtı option'ı taşıyor (reject'te 4.02 alanlar taşımaz, beklenen).
Denetim (küçük deneme 12, ana koşu 45, kapı 60, prova 36 oturum; hepsi ilk denemede, düşen paket 0):
 - 141/141 oturumda ısınma 4000/4000, son ısınma paketi t = -0,15 s ya da daha erken; istek = yanıt; oturum içi el sıkışma 0; OSCORE düz istek 0; blok etiketi hatası 0; near_boundary beklenenle aynı.
 - İstek dizisi iter 12'nin aynı REP'iyle aynı. Tek fark aiocoap token sayacının 3 bayta geçmesi (+1 B; iter 12.3'te kayıtlı). Uzun ısınma geçişi çoğunlukla ısınmaya taşıyor: düğümün bütün oturumu +1 B oluyor.
 - OSCORE'da Observe yanıtının Partial IV'si iter 12'de 1 B idi, şimdi hep 2 B (sunucu sayacı ısınmada 255'i geçiyor).
Koşu:
 - Bütün oturumlar commit 6531207a5c4c; imajlar coap-server=867c317f9908, capture=89868a8ad22b, iot-node=98c2fb248a43, pipeline=c257d70d7a24.
 - Ana koşunun 45 oturumundan 7'si küçük denemeden (aynı commit, aynı imaj özetleri): fuzzing_dtls-cookie-on_p2_r1; reject_{nosec,oscore,dtls-cookie-on}_p2_r1; observe_{nosec,oscore,dtls-cookie-on}_p2_r1.
 - Spec'te beklenen 9 idi. fuzzing nosec r1 ve fuzzing oscore r1 yeniden koşuldu: küçük deneme sırasında başka bir betik ~5 dk bir çekirdeği meşgul etmişti, gecikme ölçümü etkilenmiş olabilirdi. Karar sonuçlara bakılmadan verildi.
S - B gecikme farkı, eski ve yeni ısınma, AYNI REP'ler (ms, oturum medyanı; fuzzing ve reject r1–r2, observe yalnız r1):
  fuzzing nosec 0,121 -> 0,010   oscore 0,128 -> 0,019   dtls 0,138 -> 0,019
  reject  nosec 0,107 -> 0,011   oscore 0,117 -> 0,014   dtls 0,131 -> 0,037
  observe nosec 0,265 -> 0,081   oscore 0,179 -> 0,087   dtls 0,288 -> 0,080
  Fuzzing ve reject'te fark KÜÇÜLDÜ, observe'da küçüldü ama SÜRÜYOR.
  B isteklerinin gecikmesi de düştü (ör. nosec 0,35 -> 0,25 ms): ısınma hem simetrik hem iki kat uzun. Düşüşün ne kadarının simetriden, ne kadarının uzunluktan geldiği bu veriyle ayrılamaz.
b) Yeni veri, r1–r5 (medyan [en az..en çok] | üçte birler 1, 2, 3):
  fuzzing nosec 0,015 [-0,001..0,018] | 0,037 0,003 0,013   oscore 0,020 [-0,020..0,054] | 0,007 0,011 0,003   dtls 0,023 [0,002..0,056] | 0,014 0,035 0,029
  reject  nosec 0,013 [0,009..0,022] | 0,011 0,021 0,011   oscore 0,019 [0,007..0,029] | 0,014 0,028 0,013   dtls 0,032 [0,017..0,042] | 0,043 0,037 0,011
  observe nosec 0,089 [0,081..0,112] | 0,089 0,094 0,094   oscore 0,091 [0,075..0,104] | 0,092 0,108 0,091   dtls 0,104 [0,080..0,123] | 0,115 0,099 0,091
  Kalan fark: reject'te 15/15, fuzzing'de 12/15, observe'da 15/15 oturumda pozitif. Observe'da oturum boyunca küçülmüyor.
  Yeniden kullanılan 7 | yeni 38 oturum (medyan): fuzzing nosec - | 0,015; oscore - | 0,020; dtls 0,002 | 0,029. reject nosec 0,009 | 0,017; oscore 0,019 | 0,015; dtls 0,032 | 0,030. observe nosec 0,081 | 0,092; oscore 0,087 | 0,097; dtls 0,080 | 0,111.
a) RF, aynı düğüm, oturum ortalaması AUROC, r1–r5 (A_boyut / A_zaman / A / M+B / A_boyut+M+B / A+M+B):
  fuzzing nosec  0,53 / 0,60 / 0,58 / 1,00 / 1,00 / 1,00
  fuzzing oscore 0,52 / 0,53 / 0,58 / 0,54 / 0,49 / 0,59
  fuzzing dtls   0,45 / 0,51 / 0,45 / 0,50 / 0,44 / 0,45
  reject  nosec  0,95 / 0,52 / 0,95 / 1,00 / 1,00 / 1,00
  reject  oscore 0,96 / 0,48 / 0,95 / 0,58 / 0,97 / 0,97
  reject  dtls   0,98 / 0,56 / 0,97 / 0,50 / 0,97 / 0,97
  observe nosec  0,51 / 0,84 / 0,84 / 0,96 / 0,95 / 0,95
  observe oscore 0,59 / 0,72 / 0,80 / 0,95 / 0,95 / 0,95
  observe dtls   0,48 / 0,67 / 0,65 / 0,50 / 0,48 / 0,65
  Aynı REP'lerde (r1–r2) eski -> yeni, fuzzing A: nosec 0,81 -> 0,61, oscore 0,70 -> 0,57, dtls 0,73 -> 0,43. A_zaman: 0,87 -> 0,60, 0,69 -> 0,56, 0,72 -> 0,52.
c) Gözlemci uzaklığı, A, sd 0 / 0,1 / 0,5 / 1 / 5 ms, "kirp" (spec):
  fuzzing nosec 0,58 0,55 0,54 0,53 0,54   oscore 0,58 0,55 0,52 0,55 0,53   dtls 0,45 0,46 0,45 0,46 0,45
  reject  nosec 0,95 0,95 0,94 0,95 0,95   oscore 0,95 0,96 0,96 0,96 0,95   dtls 0,97 0,98 0,97 0,97 0,97
  observe nosec 0,84 0,74 0,66 0,69 0,69   oscore 0,81 0,74 0,68 0,69 0,69   dtls 0,65 0,63 0,55 0,55 0,57
  "net" (ek): fuzzing nosec 0,58 0,52 0,52 0,51 0,52; oscore 0,58 0,54 0,50 0,52 0,51; dtls 0,45 0,45 0,45 0,45 0,44. reject 0,94–0,98, değişmiyor. observe nosec 0,84 0,61 0,50 0,49 0,50; oscore 0,81 0,66 0,57 0,57 0,58; dtls 0,65 0,60 0,49 0,48 0,48.
Okuma (teşhis, hüküm değil): 0,1 ms'lik farkın büyük bölümü ısınmaya bağlıydı. Observe=0'ın farkı ısınmayla kaybolmuyor (iter 10a'daki "ilişki kurma" açıklamasıyla uyumlu, kanıt değil) ve DTLS'te sınıf 4'ün "gizli" öngörüsünü (H1b) A üzerinden ilgilendiriyor.

Karar 13.3: Kapı 3, sham p2 r1–r20 × 3 kip, simetrik ısınma (feat/response-time). Kural 8, kural 6; H3, H1a, H1b'nin şifreli hücreleri, RQ1. Pilot, bulgu değil.
Ölçüt kapı 2 ile AYNI: aynı düğüm, RF, A ve A+M+B, üç kipte oturum ortalaması 0,44–0,56.
Koşu: 60 oturum baştan koşuldu (küçük denemenin 3 sham oturumu data/archive_i13_trial_sham'e taşındı). Commit ve imajlar 13.2 ile aynı. 60/60 ilk denemede, düşen paket 0, 2 sa 21 dk. Zincir betiği testbed/chain_iter13.sh; koşu sırasında analiz yok.
Kapı tablosu (ortalama [%95 GA] | blok düzeyi; A / M+B / A+M+B):
  nosec  0,490 [0,463–0,518] | 0,464   0,479 [0,469–0,489] | 0,410   0,480 [0,450–0,509] | 0,455
  oscore 0,525 [0,498–0,554] | 0,555   0,481 [0,468–0,493] | 0,444   0,525 [0,497–0,552] | 0,556
  dtls   0,526 [0,503–0,547] | 0,567   0,500 [0,500–0,500] | 0,500   0,522 [0,499–0,545] | 0,567
Oturum başına AUROC (pencere, r1..r20):
  nosec  A      0,385 0,439 0,468 0,630 0,458 0,558 0,514 0,400 0,397 0,460 0,499 0,428 0,510 0,571 0,577 0,505 0,561 0,515 0,458 0,476
  nosec  A+M+B  0,385 0,434 0,472 0,642 0,467 0,555 0,511 0,364 0,382 0,457 0,533 0,406 0,476 0,525 0,543 0,537 0,512 0,507 0,448 0,451
  oscore A      0,680 0,413 0,464 0,533 0,600 0,537 0,547 0,486 0,562 0,468 0,618 0,490 0,531 0,463 0,495 0,501 0,558 0,467 0,624 0,461
  oscore A+M+B  0,630 0,432 0,456 0,540 0,598 0,573 0,589 0,533 0,567 0,423 0,605 0,532 0,522 0,428 0,506 0,466 0,532 0,468 0,612 0,479
  dtls   A      0,558 0,587 0,558 0,540 0,497 0,471 0,458 0,548 0,496 0,609 0,629 0,532 0,484 0,486 0,437 0,555 0,529 0,470 0,559 0,510
  dtls   A+M+B  0,552 0,591 0,537 0,536 0,472 0,494 0,485 0,566 0,501 0,593 0,637 0,538 0,485 0,486 0,413 0,538 0,497 0,453 0,559 0,511
KAPI 3 GEÇTİ: 6/6 hücre aralıkta. 13.4'e geçildi.
NOT: DTLS A'nın GA alt sınırı 0,503, yani GA 0,5'i içermiyor. Ölçüt ortalama üzerinden tanımlı olduğu için kapıyı etkilemiyor; ölçüt değiştirilmedi. Doğrulayıcı koşunun sham satırında (10 REP) izlenmeli.

Karar 13.4: Kalan hücrelerin provası, 720 listesi, yeniden üretim ve kesinti denemesi (feat/response-time). RQ1, RQ5, H5, N1, kural 6 ve 7. PİLOT, BULGU DEĞİL; hücre başına 2 REP, yorum yok.
Prova: 36 oturum (amplification p2; reject p3; reject ve observe p1; libcoap fuzzing ve reject p2; r1–r2). 36/36 ilk denemede, düşen paket 0, 1 sa 25 dk. Commit ve imajlar 13.2 ile aynı.
Tek komut: evaluate.py --profile p2 bütün tabloları üretiyor (ablasyon, A alt grupları, saf/denetimli, LOAO, çapraz yığın, dolgu, sabit yanıt, sham, kontroller).
 - Eklenen: profil karşılaştırması (dolgu p2|p3, sabit yanıt p2|p1; yalnız ortak REP'ler, eğitim boyu eşit), F2'nin p1 ve p3 satırları, çapraz yığın paralel.
 - Eklenen: "done" işareti olmayan oturum yüklenmez, adı UYARI olarak yazılır (kesinti denemesinin sonucu).
 - Doğrulama: iter 12 verisinde 12 tablonun 11'i eski çıktıyla bayt bayt aynı, 12.'de yalnız yeni "profile" sütunu var.
 - Koşular pipeline=c257d70d7a24 ile yapıldı; güncel evaluate.py koşulardan sonra derlendi: pipeline=06b33efb9fc3. extract_features.py değişmedi.
Tablolar (RF, aynı düğüm; A / M+B / A+M+B):
  amplification p2: üç kipte A ve A+M+B 1,00; M+B nosec 1,00, oscore 0,54, dtls 0,50.
  dolgu, reject A p2 -> p3 (r1–r2): nosec 0,94 -> 0,59, oscore 0,96 -> 0,56, dtls 0,91 -> 0,53. A+M+B: 1,00 -> 1,00, 0,97 -> 0,58, 0,92 -> 0,54.
  sabit yanıt, A p2 -> p1 (r1–r2): reject 0,94 -> 1,00, 0,96 -> 1,00, 0,91 -> 1,00; observe 0,88 -> 0,65, 0,83 -> 0,90, 0,42 -> 0,79.
  çapraz yığın A+M+B, aio->lib | lib->aio: fuzzing nosec 1,00 | 1,00, oscore 0,56 | 0,50, dtls 0,44 | 0,43; reject nosec 1,00 | 1,00, oscore 0,98 | 0,94, dtls 1,00 | 0,96.
  LOAO A+M+B (nosec / oscore / dtls): amplification 0,92 / 0,73 / 0,84; fuzzing 0,95 / 0,54 / 0,53; reject 0,99 / 0,49 / 0,57; observe 0,94 / 0,69 / 0,58.
  Permütasyon ortalaması 15/15 hücrede 0,497–0,507.
  F2: p3'te Observe'suz isteğe verilen yanıt tek boyut (nosec 338/338, oscore 340/340, dtls 341/342). DTLS'teki tek sapma denetimin eşleme sınırı: r1'de benign istemci NoSec'ten bir istek fazla göndermiş (99/98), bu son isteğin Observe bayrağı NoSec'ten alınamıyor; yanıt boyutu (127 B) Observe yanıtınınki. Veri hatası değil, denetim değiştirilmedi.
Gözlem: amplification_oscore_p2_r2'de sunucu bir isteği OSCORE replay korumasıyla 4.01 döndürerek reddetti (~18 bin istekte 1). İstemcinin PIV'leri yinelenmiyor; pcap'te iki istek ters sırada. Oturum geçerli sayıldı.
720 listesi: testbed/lists/confirmatory.txt, üreten make_confirmatory.py (tohum CONFIRMATORY-v1). KOŞULMADI. SHA-256 da24d3f55ef9011a35f4972c9f8e8d02fac9262ff0c1c470b4cd056a275b0da7.
 - Art arda iki oturum ne aynı kipte ne aynı sınıfta. Hücre dağılımı charter matrisiyle aynı. Beklenen 28,3 saat, 3,2 GB (amplification 15,5 MB, diğerleri 2,8 MB/oturum).
Yeniden üretim (fuzzing nosec p2 r3; reject oscore libcoap p2 r2; observe dtls p2 r3 ikinci kez koşuldu; tablolara ilk koşular girdi):
 - Blok deseni, tohumlar, etiket aralıkları (t0'a göre) aynı. Ortak isteklerin boyut dizisi aynı (6/6 dizi; birinde sabit +1 B token farkı). İstek sayısı en çok 1 fark.
 - İSTEK BAZINDA ETİKET TAM AYNI DEĞİL: A2 isteklerinin 92/94, 94/97, 94/99'u aynı etiketi aldı. Blok sınırına yakın istek komşu bloğa kayıyor: istemci döngüsünün başlangıcı start_ts'e göre saniye altı oynuyor, gecikmeler birikiyor.
 - Fuzzing'de kayan istek varyant sırasını da kaydırıyor (varyant S isteğinin sırasına bağlı): option listesi 51/94 istekte aynı, boyut 94/94 aynı.
 - Aynı durum aynı REP'in üç kipi arasında da geçerli. Sınıra bitişik pencereler (near_boundary) analiz dışında. Düzeltilmedi; tasarım değişikliği olurdu.
Kesinti denemesi (r38, 3 oturum, matris dışı): ikinci oturumun ortasında koşucunun süreç ağacı zorla öldürüldü, liste yeniden başlatıldı.
 - Yarım oturum done sayılmadı; biten birinci oturum atlandı; ikincisi baştan koşuldu, üçüncüsü tamamlandı.
 - Kapsayıcılar kesintiden sonra çalışmayı sürdürüyordu; yeniden başlatmada temizlendi. Yeni pcap'in ilk paketi yeniden başlatmadan sonra, eski paket yok.
 - Koşucu değiştirilmedi. Bulunan açık (başarısız oturumun diskte kalan CSV'si analize girebilirdi) evaluate.py'deki done süzgeciyle kapatıldı.
Dondurma taslağı: contracts/freeze_draft.md (TASLAK, onaylanmadı).
SAPMALAR: (i) Yeniden kullanılan oturum 9 değil 7 (Karar 13.2). (ii) Zincir sürerken commit atılmadı; bölüm commit'leri koşulardan sonra. (iii) "net" gürültü kipi spec dışı ek (Karar 13.1).

Karar 14.1: Doğrulayıcı liste, 780 oturum (feat/confirmatory-prep). Kural 5 (pilot veri doğrulayıcı analize girmez); H1a, H1b, H2, H3, H4, H5. Koşu YAPILMADI.
Sorun: eski liste r1-r30 kullanıyordu. 114 oturumun adı pilotla aynıydı; koşucu bunları "done" sayıp atlayacak, pilot veri asıl veriye karışacaktı. İstek tohumları da aynı olurdu.
 - REP r101'den başlar: 30'lu hücreler r101-r130, 10'lular r101-r110. Sham 10 -> 30 REP (H3 hücrelerine aynı kesinlikte referans; H3, RQ4). Toplam 780. Tohum CONFIRMATORY-v2, bir kez üretildi; dağılıma bakıp tohum değiştirilmedi.
 - Art arda iki oturum ne aynı kipte ne aynı sınıfta (betikte assert).
 - SHA-256 5ab1c041156ea32371fb6f4948a68f2e2b46b7dd2961bf63fec309f0e4d60c6c. Önceki özet (da24d3f5…) geçersiz.
 - Denetim (testbed/lists/check_confirmatory.py): data/ altında arşivler dahil 3425 dosyada listedeki oturuma ait 0; 13 pilot listesiyle ortak ad 0, ortak tohum anahtarı 0. Denetleyici eski listede KALDI veriyor.
 - Blok deseni (BSSB/SBBS dörtlü sayısı; kip ve yığın aynı deseni paylaşır): amplification 47/43, fuzzing 48/42, reject p2 40/50, reject p3 45/45, reject p1 17/13, observe p2 49/41, observe p1 11/19, sham 45/45. Toplam 302/298.
 - session.sh yalnız r1-r40'ı kabul ediyordu; doğrulama satırına r90-r99 (deneme) ve r101-r130 eklendi. Dosya imajların içinde değil, bağlanan klasörde. r1-r40'tan 7 REP x 5 sınıf x 3 kipte türetilen bütün değerler (desen, tohum, ad, port) önce/sonra aynı.

Karar 14.2: Koşucu, tekrarlanabilirlik (feat/confirmatory-prep). Bütün hipotezler (H1a-H5): hangi oturumun neden yinelendiği ya da eksik olduğu izlenebilir olmalı; kural 5. Trafik üreten kod, ısınma, çizelge, öznitelik değişmedi.
 - Teknik denetimden kalan oturum en çok 2 kez yinelenir (toplam 3 deneme). Sayaç data/failed/<SID>/tryN klasörleridir; yeniden başlatınca sıfırlanmaz. Üçüncüden sonra VAZGECILDI, eksik oturum olarak raporlanır.
 - Kalan denemenin bütün dosyaları (pcap, etiket, session, CSV, ısınma işareti, log) o klasöre taşınır; nedeni neden.txt ve data/failed/kayit.tsv'de.
 - Kesinti deneme sayılmaz, kesintiN klasöründe ve kayıtta "kesinti" olarak durur. Sinyal yakalanamadan kapanma (pencere, elektrik) bir sonraki başlatmada yarım dosyalardan anlaşılır.
 - Docker'ın durması da kesinti sayılır ve koşu durur. Yoksa gece Docker kapanırsa kalan bütün oturumlar saniyeler içinde 3 denemesini tüketirdi.
 - Ön denetim (yalnız confirmatory.txt): dondurma dosyasındaki commit, dört imaj özeti, liste SHA-256'sı, çalışma ağacı. HEAD dondurulan commit'ten yalnız contracts/freeze_draft.md'de ayrılabilir (dosya kendi commit'inin özetini içeremez). İzlenen dosyada değişiklik ya da testbed/common, testbed/lists, pipeline altında izlenmeyen dosya "kirli" sayılır; başka yerdeki izlenmeyen dosya sayılmaz. İmajlar ve testbed/ ile pipeline/ kodu her oturumdan önce yeniden denetlenir.
 - data/STOP: o anki deneme bitince durur, dosyayı siler, aynı komutla sürer. Kalan oturum ve tahmini süre her oturumdan sonra log'da.
 - Aynı anda ikinci koşucu başlamaz (kilit); iki koşucu birbirinin kapsayıcılarını kapatırdı.

Karar 14.3: Doğrulayıcı analiz, pipeline/confirm.py (feat/confirmatory-prep). H1a, H1b, H2, H3, H4, H5; charter v0.13 "Karar kuralları".
ZAMAN KAYDI: H1a, H1b, H4 ve H5'in sayısal kuralları pilot veri görüldükten SONRA, doğrulayıcı koşudan ÖNCE yazıldı (2026-12-26). H2'nin eşiği (0,90) ve H3'ün ölçütü (üst sınır <= 0,55) pilottan önce vardı, değişmedi; H3'ün ÇÜRÜTÜLDÜ koşulu ve hepsinin 10000'lik eşleştirilmiş bootstrap'la uygulanışı bu iterasyonda yazıldı. Makalede böyle belirtilmeli.
Kurallar (RF, aynı düğüm, 1 s, REP'e göre bölme; farklar REP eşleştirmeli, oturum bootstrap'ı 10000, yüzdelik GA):
 - H1a (RQ1) sınıf 2, A+M+B: NoSec-OSCORE %95 GA alt > 0 VE OSCORE-DTLS %90 GA (-0,05; 0,05) içinde.
 - H1b (RQ1) sınıf 4, M+B: OSCORE-DTLS %95 GA alt > 0 VE NoSec-OSCORE %95 GA üst < 0,05.
 - H2 sınıf 1, A+M+B: üç kipte %95 GA alt > 0,90.
 - H3 sınıf 2, A+M+B: OSCORE ve DTLS'te %95 GA üst <= 0,55; birinde alt > 0,55 ise ÇÜRÜTÜLDÜ. Yanında, karara girmeden, A_boyut+M+B ve sham.
 - H4 (RQ4) sınıf 2: OSCORE ve DTLS'te saf - denetimli %95 GA alt > 0 (saf = rastgele pencere bölmesi + S_, evaluate.py'deki koşul).
 - H5 (RQ5) sınıf 3, A: OSCORE ve DTLS'te p2 alt > 0,55 VE p2-p3 %95 GA alt > 0.
 - Öbür bütün durumlar KARARSIZ; ÇÜRÜTÜLDÜ yalnız H3'te var. Hesaplanamayan (eksik) hücre SAĞLANDI veremez.
Girdi: yalnız confirmatory.txt'deki, done işaretli, dondurulan commit'li oturumlar; liste özeti dondurma dosyasıyla uyuşmazsa durur. Eksik oturum sayısı ve nedeni en üstte; koşu bitmeden çalıştırılırsa "ara durum" uyarısı yazar.
Hesap tek yerde: model, bölme, metrik ve bootstrap evaluate.py'den evalcore.py'ye TAŞINDI, iki betik de onu kullanır. Doğrulama: evaluate.py'nin 13 tablosu (141 pilot oturum) taşımadan önceki çıktıyla bayt bayt aynı.
evaluate.py'ye --list eklendi (yalnız listedeki oturumlar); pilot ve r101+ birlikte bulunur ve --list verilmezse durur (kural 5).
Testler (pipeline/test_confirm.py, 12 test, hepsi geçti): sentetik pencere skorlarıyla her kuralın verebildiği bütün sonuçlar (H3: üç sonuç; öbürleri: SAĞLANDI ve KARARSIZ, ters yönde bile ÇÜRÜTÜLDÜ vermiyor), sınır eşitlikleri, eksik hücre, REP eşlemesi, girdi seçimi.
Pilot veriyle çalıştırıldı (117 oturum, ~10 s); yalnız çalıştığını gösterir, hüküm yazılmadı.

Karar 14.4: Koşucu denemesi (feat/confirmatory-prep; commit bf23710). Bütün hipotezler (veri bütünlüğü). Matris dışı REP'ler (r90-r93); veri data/archive_i14_deneme'de, hiçbir analize girmez.
 - İki normal oturum (sham nosec r90, fuzzing oscore r90) ilk denemede bitti; satır 175 ve 178, düşen paket 0.
 - reject dtls r91 bilerek bırakıldı (yakalama kapsayıcısı dışarıdan öldürüldü, compose rc=137): 3 denemenin üçü de ayrı klasörde, pcap'leri farklı, nedenleri kayıtta. Aralarda koşucu iki kez kesildi (zorla öldürme; SIGINT): ikisi de "kesinti" olarak saklandı, deneme sayılmadı; sayaç yeniden başlatmalarda 1 -> 2 -> 3 sürdü. Üçüncüden sonra VAZGECILDI, sonraki başlatmada atlandı.
 - STOP: sham oscore r92 bitince durdu, dosyayı sildi; aynı komut observe nosec r93'ten sürdü.
 - İkinci koşucu başlatılamadı.
 - Ön denetim (ayrı klonda): doğru dosyayla geçti; yanlış imaj özeti, yanlış liste özeti, kirli ağaç, dondurmadan sonra kod commit'i ve testbed/common altında izlenmeyen dosya durumlarında kaldı. Yanlış imaj özetiyle gerçek koş komutu da oturum başlatmadan durdu.
 - Sınır: SIGINT Git Bash'te taklit edildi; bu durumda docker compose o anki oturumu bitirdikten sonra koşucu durdu (~2 dk). Gerçek pencerede Ctrl-C denenmedi. Önerilen durdurma yolu data/STOP.

Karar 14.5: Dondurma dosyası ve imaj arşivi (feat/confirmatory-prep). Bütün hipotezler. contracts/freeze_draft.md: TASLAK, onaylanmadı; bekleyen tek karar hoca onayı.
 - coap-server 867c317f9908, capture 89868a8ad22b, iot-node 98c2fb248a43: kapı 3'teki imajlar, DEĞİŞMEDİ. pipeline 326be7d2c9a0: yeni (evalcore.py, confirm.py, test_confirm.py, evaluate.py); extract_features.py aynı.
 - Dört imaj docker save ile testbed/image_archive/ altında (depoda değil). Arşivdeki imaj özetleri çalışan imajlarla aynı, bütün parçaların SHA-256'sı tutuyor. docker load ile geri yükleme denenmedi.
 - Koşu sürerken yalnız dondurma dosyası commit edilebilir; başka bir commit, sürdürmede ön denetimi durdurur.
SAPMALAR (iter 14): (i) session.sh'ın REP doğrulama satırı genişletildi; yoksa r90+ ve r101+ hiç koşmuyordu. Trafiğe etkisi yok (Karar 14.1). (ii) evaluate.py'nin hesap işlevleri evalcore.py'ye taşındı (Karar 14.3). (iii) Spec dışı ekler: tek koşucu kilidi, Docker durunca durma, oturum öncesi imaj/kod denetimi, evaluate.py --list ve pilot/doğrulayıcı karışma koruması, --durum ve --denetle. (iv) testbed/kontrol.py izlenmeyen dosya olarak kaldığı için "kirli" sayılmıyor (Karar 14.2).

Karar 15.1: Dondurma ve doğrulayıcı koşunun kaydı (feat/confirmatory-analysis; freeze-v1'den). H1a, H1b, H2, H3, H4, H5; kural 5. Sonuç sayısı bu dosyada yazılmaz.
 - Hoca onayı 2026-12-26 (kullanıcı aracılığıyla): karar kuralları ve 0,55 sınırı, aynı düğüm karşılaştırması, 10 s'lik bloklu düzen onaylandı; 16-48 baytlık yanıt aralığı ve yaklaşık %10 Observe oranına itiraz yok. Oturum sayısı, sham 30 REP ve başarısız oturum kuralı ekibin kararıdır. Karar 14.5'teki "TASLAK, onaylanmadı" böylece kapandı: contracts/freeze_draft.md DONDURULDU, etiket freeze-v1 (3d25758), kod commit'i a065c0d.
 - Koşu: başlangıç 2026-12-26 13:00:36, bitiş (LISTE SONU) 2026-12-28 01:04:03 (UTC+3). 780/780 oturum bitti, vazgeçilen 0, düşen paket 0. Bütün oturumlarda commit ve dört imaj özeti dondurulanla aynı.
 - Durdurma: 2026-12-26 14:36:12'de STOP dosyasıyla oturumlar arasında durdu, 19:36:05'te aynı komutla sürdü (yaklaşık 5 saat ara). Yarım kalan oturum yok.
 - Başarısız deneme 1: amplification dtls p2 r112, deneme 1, 2026-12-27 06:24:39, "satir sayisi aralik disi: 203" (kabul aralığı 180-200). Dondurulan kurala göre yinelendi, deneme 2 geçti; ilk denemenin dosyaları data/failed altında. Kesilen oturum 0.
 - Veri, analizden önce depo dışına yedeklendi; dosya sayısı ve toplam bayt aynı.

Karar 15.2: Doğrulayıcı analiz ve keşifsel ekler (feat/confirmatory-analysis).
 - confirm.py, evaluate.py (--list confirmatory.txt; aiocoap ve libcoap) ve diag_latency.py dondurulan pipeline imajıyla (326be7d2c9a0) değiştirilmeden koştu. Karar kuralları, eşikler, model, öznitelikler, tohum değişmedi. Oturum atılmadı, analiz için yinelenmedi.
 - pipeline/extra.py YENİ ve KEŞİFSEL; doğrulayıcı sonuçlar görüldükten SONRA yazıldı, hipotez kararına girmez. İmaja eklenmedi, salt okunur bağlandı; hesap imajdaki evalcore.py'de. Kapsam: RQ3 (öznitelik grupları, RF/LR/MLP; REP eşleştirmeli iki yönlü Wilcoxon, 36 ve 24 testlik iki ayrı Holm ailesi), kural 6 (zaman kayması), RQ5 (dolgu maliyeti).
 - Seçimler: Wilcoxon'da sıfır farklar atılır, bütün farklar sıfırsa p = 1. Zaman kaymasında yarı = 780 oturumun başlangıç sırasında ilk 390 / son 390; etiket oturum içinde sabit olduğundan oturum başına AUROC tanımsız, birleşik pencere ve oturum ortalama skoru AUROC'u verilir. Dolgu maliyetinde bayt = Ethernet çerçevesi, el sıkışma hariç, trafik sınıfı başına (benign istemci, A2-benign, saldırı).
 - Sınır: istek tohumunda PROFILE bulunduğundan reject p2 ve p3'ün aynı REP'i aynı istek dizisi değildir; toplam bayt artışı istek farkını da taşır. Bu yüzden istek artışı ve yanıt başına artış ayrıca yazılır.
SAPMALAR: (i) Koşu kesintisiz planlanmıştı, bir kez STOP ile durduruldu (Karar 15.1).

Karar 15.3: Reject p3'teki 1 baytlık yanıt farkının incelemesi (feat/confirmatory-analysis; pipeline/extra_p3.py). RQ5; KEŞİFSEL, doğrulayıcı sonuçlardan SONRA yazıldı. H5'in kararı, eşikler, confirm.py ve mevcut sonuçlar değişmedi; yeni oturum yok. Sonuç sayısı bu dosyada yazılmaz.
 - Bulunan alan: TOKEN UZUNLUĞU. aiocoap'ın token sayacı rastgele 2 baytlık değerden başlıyor; ısınmada 0xFFFF'i geçen düğümün token'ı 3 bayt, o oturumdaki bütün istek ve yanıtları 1 bayt uzun. Aynı olgu iter 12.3'te kayıtlıydı. NoSec ve OSCORE'da token pcap'te doğrudan görülüyor; DTLS'te görünmediğinden aynı sıradaki NoSec isteğiyle boy farkından çıkarıldı, yanıt boylarıyla tutuyor.
 - Sunucu dolgusu doğru çalışıyor: payload bütün p3 yanıtlarında 48 B. "p3'te kip içinde tek boyut" ifadesi (session.md) token uzunluğu eşitse geçerlidir.
 - Uzunluk düğüm-oturum düzeyinde sabit, saldırı/benign etiketine bağlı değil. İstisna, sayacın oturum sürerken geçmesidir (karışık oturum). F2'nin "önceki son istek" eşlemesi token eşlemesiyle aynı sonucu veriyor.
 - Ayrı bir fark: Observe'lu istekte normal yanıt (Observe option'ı taşır) ile 4.02 yanıtı (taşımaz) aynı boyda değil; dolgu bunu kapatmıyor. F2 yalnız Observe'suz isteklere baktığı için bunu göstermez.
 - Token üretimi değiştirilmedi. pcap'ten okunan paketler paket CSV'siyle satır satır aynı.
 - AUROC koşulları: (a) olduğu gibi; (b) Observe'lu isteği olan pencereler dışarıda; (c1) yalnız token fazlası yanıttan çıkarılmış; (c2) kipteki bütün yanıtlar tek boya getirilmiş (token ve Observe farkı birlikte). c2 ve b+c2 spec'teki (c)'ye ektir: c1 yalnız token'ı giderir, Observe farkını bırakır.
 - Bulgu: token fazlası çıkarılınca (c1) p3'teki iz azalmıyor; Observe'lu pencereler çıkarılınca ya da yanıt boyları eşitlenince azalıyor. İzi en çok A_bwd_bytes taşıyor; kaynağı Observe'lu isteklerde yanıt boyu farkı. Ondan sonra kalan zayıf iz A_duration'da (= A_iat_mean, çoğu pencerede tek istek-yanıt var); olası neden sunucu işleme süresi, sınanmadı. Sayılar data/results/extra_p3'te.
