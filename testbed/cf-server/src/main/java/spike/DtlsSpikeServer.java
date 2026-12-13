package spike;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;

import org.eclipse.californium.core.CoapResource;
import org.eclipse.californium.core.CoapServer;
import org.eclipse.californium.core.coap.CoAP.ResponseCode;
import org.eclipse.californium.core.config.CoapConfig;
import org.eclipse.californium.core.network.CoapEndpoint;
import org.eclipse.californium.core.server.resources.CoapExchange;
import org.eclipse.californium.elements.config.Configuration;
import org.eclipse.californium.scandium.DTLSConnector;
import org.eclipse.californium.scandium.config.DtlsConfig;
import org.eclipse.californium.scandium.config.DtlsConfig.DtlsRole;
import org.eclipse.californium.scandium.config.DtlsConnectorConfig;
import org.eclipse.californium.scandium.dtls.cipher.CipherSuite;
import org.eclipse.californium.scandium.dtls.pskstore.AdvancedSinglePskStore;

/**
 * DTLS spike sunucusu: Californium + Scandium, PSK'lı CoAPS.
 *
 * Cookie (HelloVerifyRequest) yapılandırmayla açılıp kapanır:
 *   COOKIE=on  -> DtlsConfig.DTLS_USE_HELLO_VERIFY_REQUEST = true (varsayılan)
 *   COOKIE=off -> DtlsConfig.DTLS_USE_HELLO_VERIFY_REQUEST = false
 * Aynı jar, aynı imaj; iki mod arasındaki tek fark bu bayrak.
 */
public class DtlsSpikeServer {

    static {
        CoapConfig.register();
        DtlsConfig.register();
    }

    private static final String PSK_IDENTITY = "client1";

    /** PSK repoda değil: Docker secret olarak /run/secrets/dtls_psk'ye bağlanır. */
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

    public static void main(String[] args) {
        String cookie = System.getenv().getOrDefault("COOKIE", "on");
        boolean useHvr = !"off".equalsIgnoreCase(cookie);
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "5684"));

        Configuration cfg = Configuration.createStandardWithoutFile();
        cfg.set(DtlsConfig.DTLS_ROLE, DtlsRole.SERVER_ONLY);
        cfg.set(DtlsConfig.DTLS_USE_HELLO_VERIFY_REQUEST, useHvr);
        // tinydtls (aiocoap istemcisi) yalnızca bu PSK suite'ini konuşuyor
        cfg.set(DtlsConfig.DTLS_CIPHER_SUITES, List.of(CipherSuite.TLS_PSK_WITH_AES_128_CCM_8));

        DtlsConnectorConfig dtls = DtlsConnectorConfig.builder(cfg)
                .setAddress(new InetSocketAddress(port))
                .setAdvancedPskStore(new AdvancedSinglePskStore(PSK_IDENTITY, loadPsk()))
                .build();

        CoapEndpoint endpoint = new CoapEndpoint.Builder()
                .setConfiguration(cfg)
                .setConnector(new DTLSConnector(dtls))
                .build();

        CoapServer server = new CoapServer(cfg);
        server.addEndpoint(endpoint);
        server.add(new CoapResource("time") {
            @Override
            public void handleGET(CoapExchange exchange) {
                exchange.respond(ResponseCode.CONTENT, "dtls-ok");
            }
        });
        server.start();

        // OSCORE modülü sınıf yolunda mı? (OSCORE modu için ön kontrol)
        String oscore;
        try {
            Class.forName("org.eclipse.californium.oscore.OSCoreCtx");
            oscore = "var";
        } catch (ClassNotFoundException e) {
            oscore = "YOK";
        }

        System.out.printf("Californium DTLS sunucu 0.0.0.0:%d/udp hazir (PSK, cookie=%s, HVR=%b, cf-oscore=%s)%n",
                port, useHvr ? "on" : "off", dtls.useHelloVerifyRequest(), oscore);
    }
}
