/*
 * libcoap istemci spike'ı (iterasyon 11a): tek süreç, tek oturum, 20 istek.
 *   (a) GET /time + tek Uri-Query dolgusu        x5 (dolgu 20..24: bayt-hassas ayar testi, G3)
 *   (b) (a) + Observe=0                           x5
 *   (c) attacker_a2.py fuzz_options'un 5 elective varyantı (her biri bir kez)
 *   (d) bilinmeyen kritik option 71 (0x01)        x5
 * Ortam: MODE=nosec|oscore|dtls, COAP_SERVER (varsayılan coap-server), PAD (varsayılan 20).
 * Anahtarlar yalnız çalışma anında Docker secret'larından okunur; hiçbir yere yazılmaz.
 */
#include <coap3/coap.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NREQ 20
static int done[NREQ], got_code[NREQ];
static size_t got_len[NREQ];
static uint8_t tokbuf[NREQ][8];
static size_t toklen[NREQ];
static int cur = -1;

static int read_hex_secret(const char *path, uint8_t *out, size_t want) {
  char buf[128] = {0};
  FILE *f = fopen(path, "r");
  if (!f) { fprintf(stderr, "secret dosyasi yok: %s\n", path); return -1; }
  size_t n = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) buf[--n] = 0;
  if (n != want * 2) { fprintf(stderr, "secret uzunlugu beklenmedik: %s\n", path); return -1; }
  for (size_t i = 0; i < want; i++) {
    unsigned v;
    if (sscanf(buf + 2 * i, "%2x", &v) != 1) return -1;
    out[i] = (uint8_t)v;
  }
  memset(buf, 0, sizeof(buf));
  return 0;
}

static int find_req(const coap_pdu_t *pdu) {
  coap_bin_const_t t = coap_pdu_get_token(pdu);
  for (int i = 0; i < NREQ; i++)
    if (toklen[i] == t.length && memcmp(tokbuf[i], t.s, t.length) == 0) return i;
  return -1;
}

static coap_response_t on_resp(coap_session_t *s, const coap_pdu_t *sent,
                               const coap_pdu_t *rcv, const coap_mid_t mid) {
  (void)s; (void)sent; (void)mid;
  int i = find_req(rcv);
  if (i < 0) { printf("YANIT bilinmeyen token\n"); return COAP_RESPONSE_OK; }
  size_t len = 0; const uint8_t *data = NULL;
  coap_get_data(rcv, &len, &data);
  coap_pdu_code_t c = coap_pdu_get_code(rcv);
  if (done[i]) { printf("YANIT %d tekrar/bildirim kod=%d.%02d\n", i, c >> 5, c & 31); return COAP_RESPONSE_OK; }
  got_code[i] = c; got_len[i] = len; done[i] = 1;
  return COAP_RESPONSE_OK;
}

static void on_nack(coap_session_t *s, const coap_pdu_t *sent, const coap_nack_reason_t r,
                    const coap_mid_t mid) {
  (void)s; (void)sent; (void)mid;
  printf("NACK istek=%d sebep=%d\n", cur, (int)r);
  if (cur >= 0) { done[cur] = 1; got_code[cur] = -1; }
}

static int on_event(coap_session_t *s, const coap_event_t ev) {
  (void)s;
  printf("OLAY %d\n", (int)ev);
  return 0;
}

static void add_opt(coap_optlist_t **ol, uint16_t num, size_t len, const uint8_t *v) {
  coap_insert_optlist(ol, coap_new_optlist(num, len, v));
}

/* DUP_MODE=addopt: sıralı listeyi coap_add_option ile tek tek ekler, dönüşü raporlar. */
static void add_each(coap_pdu_t *pdu, coap_optlist_t *ol, int i) {
  for (coap_optlist_t *o = ol; o; o = o->next)
    if (!coap_add_option(pdu, o->number, o->length, o->data))
      printf("OPTION_EKLENEMEDI istek=%d no=%u (addopt)\n", i, o->number);
}

/* DUP_MODE=parse: isteği ham bayt olarak kodlar (RFC 7252 §3), coap_pdu_parse ile PDU'ya çevirir. */
static size_t enc_ext(uint8_t *b, unsigned v, uint8_t *nib) {
  if (v < 13) { *nib = (uint8_t)v; return 0; }
  if (v < 269) { *nib = 13; b[0] = (uint8_t)(v - 13); return 1; }
  *nib = 14; b[0] = (uint8_t)((v - 269) >> 8); b[1] = (uint8_t)(v - 269); return 2;
}
static int raw_pdu(coap_pdu_t *pdu, coap_session_t *ses, coap_optlist_t *ol,
                   const uint8_t *tok, size_t tkl) {
  uint8_t b[512]; size_t n = 0; unsigned prev = 0;
  coap_mid_t mid = coap_new_message_id(ses);
  b[n++] = (uint8_t)(0x40 | tkl); b[n++] = COAP_REQUEST_CODE_GET;
  b[n++] = (uint8_t)(mid >> 8); b[n++] = (uint8_t)mid;
  memcpy(b + n, tok, tkl); n += tkl;
  for (coap_optlist_t *o = ol; o; o = o->next) {
    uint8_t ext[4], dn, ln; size_t hd = n++;
    size_t e1 = enc_ext(ext, o->number - prev, &dn); memcpy(b + n, ext, e1); n += e1;
    size_t e2 = enc_ext(ext, (unsigned)o->length, &ln); memcpy(b + n, ext, e2); n += e2;
    b[hd] = (uint8_t)(dn << 4 | ln);
    memcpy(b + n, o->data, o->length); n += o->length; prev = o->number;
  }
  return coap_pdu_parse(COAP_PROTO_UDP, b, n, pdu);
}

/* Kararlı ekleme sıralaması: aynı numaralı option'lar ekleme sırasını korur. */
static coap_optlist_t *sort_opts(coap_optlist_t *in) {
  coap_optlist_t *out = NULL;
  while (in) {
    coap_optlist_t *n = in; in = in->next; n->next = NULL;
    coap_optlist_t **pp = &out;
    while (*pp && (*pp)->number <= n->number) pp = &(*pp)->next;
    n->next = *pp; *pp = n;
  }
  return out;
}

/* fuzz_options(i) ile aynı: hepsi elective (çift numara). uint 0 boş değerle kodlanır. */
static void fuzz_variant(coap_optlist_t **ol, int k) {
  static const uint8_t one = 0x01, onetwo[2] = {0x01, 0x02};
  switch (k) {
  case 0: add_opt(ol, 100, 2, onetwo); break;
  case 1: add_opt(ol, COAP_OPTION_CONTENT_FORMAT, 0, NULL);
          add_opt(ol, COAP_OPTION_CONTENT_FORMAT, 0, NULL); break;
  case 2: for (int n = 100; n <= 106; n += 2) add_opt(ol, (uint16_t)n, 1, &one); break;
  case 3: for (int n = 70; n <= 74; n += 2) add_opt(ol, (uint16_t)n, 1, &one); break;
  default: add_opt(ol, 100, 1, &one);
           add_opt(ol, COAP_OPTION_CONTENT_FORMAT, 0, NULL);
           add_opt(ol, COAP_OPTION_CONTENT_FORMAT, 0, NULL); break;
  }
}

int main(void) {
  const char *mode = getenv("MODE") ? getenv("MODE") : "nosec";
  const char *host = getenv("COAP_SERVER") ? getenv("COAP_SERVER") : "coap-server";
  int pad = getenv("PAD") ? atoi(getenv("PAD")) : 20;
  const char *dupmode = getenv("DUP_MODE") ? getenv("DUP_MODE") : "optlist";
  int is_dtls = strcmp(mode, "dtls") == 0, is_oscore = strcmp(mode, "oscore") == 0;

  coap_startup();
  coap_set_log_level(getenv("LOG_INFO") ? COAP_LOG_INFO : COAP_LOG_WARN);
  coap_dtls_set_log_level(COAP_LOG_WARN);
  printf("libcoap=%s oscore_destegi=%d dtls_destegi=%d\n", coap_package_version(),
         coap_oscore_is_supported(), coap_dtls_is_supported());
  coap_tls_version_t *tv = coap_get_tls_library_version();
  if (tv) printf("tls_turu=%d tls_surumu=0x%llx\n", tv->type, (unsigned long long)tv->version);

  coap_context_t *ctx = coap_new_context(NULL);
  coap_register_response_handler(ctx, on_resp);
  coap_register_nack_handler(ctx, on_nack);
  coap_register_event_handler(ctx, on_event);

  struct addrinfo hints = {0}, *res = NULL;
  hints.ai_family = AF_INET; hints.ai_socktype = SOCK_DGRAM;
  if (getaddrinfo(host, is_dtls ? "5684" : "5683", &hints, &res) != 0) { fprintf(stderr, "adres yok\n"); return 2; }
  coap_address_t dst; coap_address_init(&dst);
  memcpy(&dst.addr.sa, res->ai_addr, res->ai_addrlen); dst.size = res->ai_addrlen;
  freeaddrinfo(res);

  coap_session_t *ses = NULL;
  if (is_dtls) {
    static uint8_t key[16];
    if (read_hex_secret("/run/secrets/dtls_psk", key, 16)) return 2;
    coap_dtls_cpsk_t setup; memset(&setup, 0, sizeof(setup));
    setup.version = COAP_DTLS_CPSK_SETUP_VERSION;
    setup.psk_info.identity.s = (const uint8_t *)"client1"; setup.psk_info.identity.length = 7;
    setup.psk_info.key.s = key; setup.psk_info.key.length = 16;
    ses = coap_new_client_session_psk2(ctx, NULL, &dst, COAP_PROTO_DTLS, &setup);
  } else if (is_oscore) {
    uint8_t sec[16];
    if (read_hex_secret("/run/secrets/oscore_master_secret", sec, 16)) return 2;
    char conf[512]; int off = snprintf(conf, sizeof(conf), "master_secret,hex,\"");
    for (int i = 0; i < 16; i++) off += snprintf(conf + off, sizeof(conf) - off, "%02x", sec[i]);
    snprintf(conf + off, sizeof(conf) - off,
             "\"\nsender_id,hex,\"01\"\nrecipient_id,hex,\"00\"\naead_alg,integer,10\nhkdf_alg,integer,-10\n");
    memset(sec, 0, sizeof(sec));
    coap_str_const_t cs = {strlen(conf), (const uint8_t *)conf};
    coap_oscore_conf_t *oc = coap_new_oscore_conf(cs, NULL, NULL, 0);
    memset(conf, 0, sizeof(conf));
    if (!oc) { fprintf(stderr, "oscore conf kurulamadi\n"); return 2; }
    ses = coap_new_client_session_oscore(ctx, NULL, &dst, COAP_PROTO_UDP, oc);
  } else {
    ses = coap_new_client_session(ctx, NULL, &dst, COAP_PROTO_UDP);
  }
  if (!ses) { fprintf(stderr, "oturum kurulamadi\n"); return 2; }

  char qbuf[256];
  for (int i = 0; i < NREQ; i++) {
    char kind = "abcd"[i / 5];
    int q = (kind == 'a') ? pad + (i % 5) : pad;
    coap_pdu_t *pdu = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, ses);
    coap_session_new_token(ses, &toklen[i], tokbuf[i]);
    coap_add_token(pdu, toklen[i], tokbuf[i]);
    coap_optlist_t *ol = NULL;
    add_opt(&ol, COAP_OPTION_URI_PATH, 4, (const uint8_t *)"time");
    if (kind == 'b') add_opt(&ol, COAP_OPTION_OBSERVE, 0, NULL);
    if (kind == 'c') fuzz_variant(&ol, i % 5);
    if (kind == 'd') { static const uint8_t one = 0x01; add_opt(&ol, 71, 1, &one); }
    memset(qbuf, 'x', (size_t)q);
    add_opt(&ol, COAP_OPTION_URI_QUERY, (size_t)q, (const uint8_t *)qbuf);
    ol = sort_opts(ol);
    if (strcmp(dupmode, "addopt") == 0) add_each(pdu, ol, i);
    else if (strcmp(dupmode, "parse") == 0) {
      if (!raw_pdu(pdu, ses, ol, tokbuf[i], toklen[i])) printf("PARSE_HATASI istek=%d\n", i);
    } else if (!coap_add_optlist_pdu(pdu, &ol)) printf("OPTION_EKLENEMEDI istek=%d (optlist)\n", i);
    coap_delete_optlist(ol);
    cur = i;
    printf("ISTEK %d tur=%c dolgu=%d token_len=%zu\n", i, kind, q, toklen[i]);
    if (coap_send(ses, pdu) == COAP_INVALID_MID) { printf("GONDERILEMEDI %d\n", i); continue; }
    for (int w = 0; !done[i] && w < 8000; w += 100) coap_io_process(ctx, 100);
    if (done[i]) printf("YANIT %d tur=%c kod=%d.%02d yuk=%zu\n", i, kind, got_code[i] >> 5,
                        got_code[i] & 31, got_len[i]);
    else printf("ZAMAN_ASIMI %d tur=%c\n", i, kind);
    for (int w = 0; w < 300; w += 100) coap_io_process(ctx, 100);
  }
  for (int w = 0; w < 2000; w += 100) coap_io_process(ctx, 100);
  coap_session_release(ses);
  coap_free_context(ctx);
  coap_cleanup();
  return 0;
}
