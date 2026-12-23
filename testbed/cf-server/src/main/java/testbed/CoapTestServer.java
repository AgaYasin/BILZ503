package testbed;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicLong;

import org.eclipse.californium.core.CoapResource;
import org.eclipse.californium.core.CoapServer;
import org.eclipse.californium.core.coap.CoAP.ResponseCode;
import org.eclipse.californium.core.coap.Option;
import org.eclipse.californium.core.coap.OptionNumberRegistry;
import org.eclipse.californium.core.config.CoapConfig;
import org.eclipse.californium.core.network.CoapEndpoint;
import org.eclipse.californium.core.network.serialization.UdpDataParser;
import org.eclipse.californium.core.network.serialization.UdpDataSerializer;
import org.eclipse.californium.core.server.resources.CoapExchange;
import org.eclipse.californium.elements.config.Configuration;
import org.eclipse.californium.scandium.DTLSConnector;
import org.eclipse.californium.scandium.config.DtlsConfig;
import org.eclipse.californium.scandium.config.DtlsConfig.DtlsRole;
import org.eclipse.californium.scandium.config.DtlsConnectorConfig;
import org.eclipse.californium.scandium.dtls.cipher.CipherSuite;
import org.eclipse.californium.scandium.dtls.pskstore.AdvancedSinglePskStore;
import org.eclipse.californium.cose.AlgorithmID;
import org.eclipse.californium.oscore.HashMapCtxDB;
import org.eclipse.californium.oscore.OSCoreCtx;
import org.eclipse.californium.oscore.OSCoreCoapStackFactory;

/**
 * Test yatağının CoAP sunucusu (Californium). Bir IoT cihazını temsil eder.
 *
 * Ortam değişkenleri:
 *   MODE   = nosec (varsayılan, UDP 5683) | oscore (UDP 5683) | dtls (UDP 5684, PSK)
 *   COOKIE = on (varsayılan) | off  -- yalnızca dtls: HelloVerifyRequest
 *   PSK_FILE = /run/secrets/dtls_psk (varsayılan) -- yalnızca dtls
 *   OSCORE_SECRET_FILE = /run/secrets/oscore_master_secret (varsayılan) -- yalnızca oscore
 *
 * Kaynaklar, eski aiocoap sunucusuyla (server/coap_server.py) birebir aynı
 * davranır ki modlar arası tek değişken güvenlik katmanı olsun:
 *   /time         küçük yanıt (normal trafik), Python isoformat() biçimi
 *   /large?n=N    N bayt 'A' (amplifikasyon hedefi), varsayılan 256, üst sınır 4096
 */
public class CoapTestServer {

    static {
        CoapConfig.register();
        DtlsConfig.register();
    }

    private static final String PSK_IDENTITY = "client1";
    // OSCORE context kimlikleri. Benign istemci ve A2 AYRI düğümdür; OSCORE'da her
    // gönderenin kendi sender-id ve dizi-numarası uzayı olmalı (aynı sid -> replay
    // çakışması). Her istemci için sunucuda bir recipient context:
    //   benign : istemci sid=0x01, rid=0x00  <->  sunucu sid=0x00, rid=0x01
    //   A2     : istemci sid=0x02, rid=0x00  <->  sunucu sid=0x00, rid=0x02
    private static final byte[] OSCORE_SERVER_SID = {0x00};
    private static final byte[][] OSCORE_CLIENT_RIDS = {{0x01}, {0x02}};
    /** Python datetime.isoformat() ile aynı: mikro saniye, 26 karakter. */
    private static final DateTimeFormatter ISO_MICROS = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSSSS");

    /** oscore modunda true: OSCORE option'sız (düz metin) istek 4.01 ile reddedilir.
     *  İstemci guard'ıyla birlikte iki taraflı düz-metin guard'ı (charter açık iş #3). */
    static volatile boolean oscoreOnly = false;

    /** Bilinmeyen KRİTİK option -> 4.02 Bad Option (RFC 7252 §5.4.1), KİPTEN BAĞIMSIZ.
     *  İter 10: endpoint'lere üç kipte de cf-oscore'un içeride kullandığı ayrıştırıcı
     *  (new UdpDataParser()) verilir; bilinmeyen kritik option ayrıştırıcıdan geçer ve
     *  ÜÇ KİPTE DE reddi bu denetim yapar (tek işlem yolu; REJECT_CRIT sayacı loglanır). Tanı metni
     *  NoSec'te kütüphanenin döndürdüğüyle bayt bayt aynıdır (iter 8 NoSec pcap'inden
     *  okundu: option'sız, Content-Format'sız). Desteklenen kritik option'lar (Uri-*,
     *  OSCORE, Block, If-*, Accept, Proxy-*) OptionSet'in kendi alanlarında tutulur ve
     *  getOthers()'a düşmez, yani reddedilmez. (RQ1, H5) */
    static final AtomicLong REJECT_CRIT = new AtomicLong();

    static boolean rejectIfUnknownCritical(CoapExchange exchange) {
        for (Option o : exchange.advanced().getRequest().getOptions().getOthers()) {
            int num = o.getNumber();
            if (OptionNumberRegistry.isCritical(num)) {
                REJECT_CRIT.incrementAndGet();
                exchange.respond(ResponseCode.BAD_OPTION, padIfP3(
                        ("Unknown critical option " + num + " is not supported!").getBytes(StandardCharsets.US_ASCII)));
                return true;
            }
        }
        return false;
    }

    static boolean rejectIfPlaintext(CoapExchange exchange) {
        if (oscoreOnly && !exchange.advanced().getRequest().getOptions().hasOscore()) {
            exchange.respond(ResponseCode.UNAUTHORIZED);
            return true;
        }
        return false;
    }

    /** Benign /time yanıt payload profili (PROFILE, contracts/session.md).
     *  p1: sabit 26 B (ISO zaman damgası; duyarlılık koşulu).
     *  p2: her yanıtta U(16;48) B rastgele yazdırılabilir ASCII (ANA profil).
     *  p3: p2 + yanıt dolgusu: /time 2.05 ve 4.02 payload'ı 48 B'ye boşlukla tamamlanır
     *      (ek option yok; payload kodlanmadan, yani OSCORE/DTLS şifrelemesinden ÖNCE).
     *      /large dolgulanmaz. (RQ5, H5)
     *  Boyut isteğin türüne (Observe vb.) veya gönderene BAKMAZ. */
    static final String PROFILE = System.getenv().getOrDefault("PROFILE", "p1").toLowerCase();
    static final int P2_MIN = 16, P2_MAX = 48;
    static final int P3_PAD_TO = 48;

    static byte[] padIfP3(byte[] b) {
        if (!"p3".equals(PROFILE) || b.length >= P3_PAD_TO) return b;
        byte[] out = Arrays.copyOf(b, P3_PAD_TO);
        Arrays.fill(out, b.length, P3_PAD_TO, (byte) ' ');
        return out;
    }

    static byte[] timePayload() {
        switch (PROFILE) {
            case "p1":
                return LocalDateTime.now().format(ISO_MICROS).getBytes(StandardCharsets.US_ASCII);
            case "p2":
            case "p3": {
                ThreadLocalRandom r = ThreadLocalRandom.current();
                byte[] b = new byte[r.nextInt(P2_MIN, P2_MAX + 1)];
                for (int i = 0; i < b.length; i++) b[i] = (byte) r.nextInt(0x21, 0x7F);
                return padIfP3(b);
            }
            default:
                throw new IllegalStateException("Desteklenmeyen PROFILE: " + PROFILE);
        }
    }

    static class TimeResource extends CoapResource {
        TimeResource() {
            super("time");
            // Observe kaydı kabul edilir (RFC 7641): Observe=0 içeren GET bir gözlem
            // ilişkisi kurar ve yanıt Observe option taşır. Benign Observe KULLANMAZ,
            // onun yanıtı değişmez. changed() hiç çağrılmaz: ek bildirim üretilmez,
            // ilişkiler yalnız birikir (observe saldırısının sunucu-durum etkisi).
            setObservable(true);
            getAttributes().setObservable();
        }

        @Override
        public void handleGET(CoapExchange exchange) {
            if (rejectIfPlaintext(exchange) || rejectIfUnknownCritical(exchange)) return;
            // byte[] sürümü: String sürümü Content-Format ekler, aiocoap eklemiyor
            exchange.respond(ResponseCode.CONTENT, timePayload());
        }
    }

    static class LargeResource extends CoapResource {
        LargeResource() { super("large"); }

        @Override
        public void handleGET(CoapExchange exchange) {
            if (rejectIfPlaintext(exchange) || rejectIfUnknownCritical(exchange)) return;
            int n = 256;
            for (String q : exchange.getRequestOptions().getUriQuery()) {
                if (q.startsWith("n=")) {
                    try {
                        n = Math.min(Integer.parseInt(q.substring(2)), 4096);
                    } catch (NumberFormatException ignored) {
                        // aiocoap sunucusu gibi: geçersizse varsayılan kalır
                    }
                }
            }
            byte[] payload = new byte[Math.max(n, 0)];
            Arrays.fill(payload, (byte) 'A');
            exchange.respond(ResponseCode.CONTENT, payload);
        }
    }

    static byte[] loadPsk() {
        Path path = Path.of(System.getenv().getOrDefault("PSK_FILE", "/run/secrets/dtls_psk"));
        try {
            // Dosyada onaltılık metin var; anahtar onun çözülmüş hali. 16 bayt,
            // çünkü aiocoap istemcisindeki tinydtls daha uzununu kabul etmiyor.
            byte[] psk = HexFormat.of().parseHex(Files.readString(path, StandardCharsets.US_ASCII).strip());
            if (psk.length != 16) {
                throw new IllegalStateException("PSK 16 bayt (32 hex karakter) olmali, " + psk.length + " bayt: " + path);
            }
            return psk;
        } catch (IOException e) {
            throw new IllegalStateException("PSK dosyasi okunamadi: " + path + " (README: DTLS PSK adimi)", e);
        }
    }

    static byte[] loadOscoreSecret() {
        Path path = Path.of(System.getenv().getOrDefault("OSCORE_SECRET_FILE", "/run/secrets/oscore_master_secret"));
        try {
            byte[] s = HexFormat.of().parseHex(Files.readString(path, StandardCharsets.US_ASCII).strip());
            if (s.length != 16) {
                throw new IllegalStateException("OSCORE master secret 16 bayt (32 hex karakter) olmali, " + s.length + " bayt: " + path);
            }
            return s;
        } catch (IOException e) {
            throw new IllegalStateException("OSCORE secret okunamadi: " + path + " (README: OSCORE secret adimi)", e);
        }
    }

    public static void main(String[] args) {
        String mode = System.getenv().getOrDefault("MODE", "nosec").toLowerCase();

        Configuration cfg = Configuration.createStandardWithoutFile();
        // aiocoap 1024 baytlık blok kullanıyor; Californium varsayılanı 512.
        // Eşitlemezsek /large yanıtları farklı parçalanır ve trafik şekli değişir.
        cfg.set(CoapConfig.MAX_MESSAGE_SIZE, 1024);
        cfg.set(CoapConfig.PREFERRED_BLOCK_SIZE, 1024);

        CoapEndpoint endpoint;
        String info;
        switch (mode) {
            case "nosec" -> {
                endpoint = new CoapEndpoint.Builder()
                        .setConfiguration(cfg)
                        .setInetSocketAddress(new InetSocketAddress(5683))
                        .setDataSerializerAndParser(new UdpDataSerializer(), new UdpDataParser())
                        .build();
                info = "NoSec, 5683/udp";
            }
            case "oscore" -> {
                // OSCORE (RFC 8613): düz CoAP/UDP 5683 üzerinde çalışır. Dış katman
                // açık (başlık, token, MID, OSCORE option), iç katman şifreli
                // (method, Uri-Path/Query, class E option, payload). aiocoap ile
                // aynı parametreler: AES-128-CCM-8 + HKDF-SHA-256, boş master salt.
                try {
                    byte[] secret = loadOscoreSecret();
                    HashMapCtxDB db = new HashMapCtxDB();
                    for (byte[] rid : OSCORE_CLIENT_RIDS) {   // benign + A2 için birer context
                        // master_salt=null -> Californium 32 sıfır bayt salt kullanır;
                        // aiocoap boş salt (b"") da HKDF'de 32 sıfıra eşit -> anahtarlar eşleşir.
                        OSCoreCtx ctx = new OSCoreCtx(secret, false,
                                AlgorithmID.AES_CCM_16_64_128, OSCORE_SERVER_SID, rid,
                                AlgorithmID.HKDF_HMAC_SHA_256, 32, null, null, 4096);
                        db.addContext(ctx);
                    }
                    // OSCORE katmanını varsayılan CoAP yığını yap (yalnız bu modda).
                    OSCoreCoapStackFactory.useAsDefault(db);
                    oscoreOnly = true;
                } catch (Exception e) {
                    throw new IllegalStateException("OSCORE context kurulamadi", e);
                }
                endpoint = new CoapEndpoint.Builder()
                        .setConfiguration(cfg)
                        .setInetSocketAddress(new InetSocketAddress(5683))
                        .setDataSerializerAndParser(new UdpDataSerializer(), new UdpDataParser())
                        .build();
                info = "OSCORE, 5683/udp (AES-128-CCM-8, HKDF-SHA-256)";
            }
            case "dtls" -> {
                boolean useHvr = !"off".equalsIgnoreCase(System.getenv().getOrDefault("COOKIE", "on"));
                cfg.set(DtlsConfig.DTLS_ROLE, DtlsRole.SERVER_ONLY);
                cfg.set(DtlsConfig.DTLS_USE_HELLO_VERIFY_REQUEST, useHvr);
                // tinydtls (aiocoap istemcisi) yalnızca bu PSK suite'ini konuşuyor
                cfg.set(DtlsConfig.DTLS_CIPHER_SUITES, List.of(CipherSuite.TLS_PSK_WITH_AES_128_CCM_8));
                DtlsConnectorConfig dtls = DtlsConnectorConfig.builder(cfg)
                        .setAddress(new InetSocketAddress(5684))
                        .setAdvancedPskStore(new AdvancedSinglePskStore(PSK_IDENTITY, loadPsk()))
                        .build();
                endpoint = new CoapEndpoint.Builder()
                        .setConfiguration(cfg)
                        .setConnector(new DTLSConnector(dtls))
                        .setDataSerializerAndParser(new UdpDataSerializer(), new UdpDataParser())
                        .build();
                info = "DTLS PSK, 5684/udp, cookie=" + (useHvr ? "on" : "off");
            }
            default -> throw new IllegalArgumentException("Bilinmeyen MODE: " + mode + " (nosec | oscore | dtls)");
        }

        timePayload();   // bilinmeyen PROFILE ise sunucu açılmadan dur
        CoapServer server = new CoapServer(cfg);
        server.addEndpoint(endpoint);
        TimeResource time = new TimeResource();
        server.add(time, new LargeResource());
        server.start();
        System.out.println("CoAP sunucusu hazir (Californium, " + info + ", PROFILE=" + PROFILE + ")");

        // Tanı: /time üzerindeki gözlem ilişkisi sayısı (yalnız log; trafiğe etkisi yok).
        Thread obsLog = new Thread(() -> {
            int last = -1;
            long lastRej = -1;
            while (true) {
                try { Thread.sleep(10_000); } catch (InterruptedException e) { return; }
                int n = time.getObserverCount();
                if (n != last) {
                    System.out.println("OBSERVE_RELATIONS /time=" + n);
                    last = n;
                }
                long rj = REJECT_CRIT.get();
                if (rj != lastRej) {   // F1: reddin hangi yoldan geldiğinin sayacı
                    System.out.println("REJECT_CRIT_COUNT=" + rj);
                    lastRej = rj;
                }
            }
        }, "observe-log");
        obsLog.setDaemon(true);
        obsLog.start();
    }
}
