/*
 * libcoap istemcisi (iter 12.3; çapraz yığın, charter N1, H1a, H3, kural 7). libcoap 4.3.5b, OpenSSL.
 * Rastgelelik BURADA YOK: libcoap_node.py, coap_common'un aynı üreteciyle (aynı tohum, aynı çekim
 * sırası) bir çizelge dosyası yazar; bu istemci onu oynatır. Satır: "obs hedef_uzunluk aralik_s".
 *   obs           : 1 ise Observe=0 (meşru %10 karar; aiocoap maybe_observe ile aynı çekim)
 *   hedef_uzunluk : aiocoap isteğinin CoAP mesaj uzunluğu = 4 + 2 (aiocoap token) + hedef option
 *                   kodlama uzunluğu. libcoap'ta Uri-Host yok ve token kendi uzunluğunda kalır;
 *                   tek Uri-Query dolgusu mesajı bu uzunluğa getirir (doğrusal rejim, >= 13 B).
 *   aralik_s      : yanıttan sonraki bekleme (U(0,5;2,0)), kırpılmaz.
 * Akış: ısınma (WARM_FILE planı: normal, fuzzing, reject, Observe; beklemesiz, dolgulu) -> işaret dosyası -> oturum dosyası (start_ts) ->
 * tek istek döngüsü. A2'de blok (BLOCK_PATTERN, BLOCK_S) gönderim anında bakılır ve YALNIZ içeriği
 * seçer: S'de fuzzing varyantı [0,2,3][i%3] ya da bilinmeyen kritik option 71; B'de benign.
 * Oturum bitince (start + SESSION_DURATION_S + 1) oturum kapatılır (DTLS close_notify oturum dışı),
 * süreç bekler; konteyneri capture bitirir. Anahtarlar yalnız /run/secrets'tan okunur.
 */
#include <coap3/coap.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

#define MAXROWS 2000
#define REQ_TIMEOUT_MS 10000

static int obs_[MAXROWS], len_[MAXROWS];
static double delay_[MAXROWS];
static int nrows;

static volatile int got;             /* güncel isteğin yanıtı geldi mi */
static int got_code;
static uint8_t cur_tok[8];
static size_t cur_tkl;

static double now(void) { struct timeval tv; gettimeofday(&tv, NULL); return tv.tv_sec + tv.tv_usec / 1e6; }

static const char *envd(const char *k, const char *d) { const char *v = getenv(k); return v ? v : d; }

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

static coap_response_t on_resp(coap_session_t *s, const coap_pdu_t *sent, const coap_pdu_t *rcv,
                               const coap_mid_t mid) {
  (void)s; (void)sent; (void)mid;
  coap_bin_const_t t = coap_pdu_get_token(rcv);
  if (t.length == cur_tkl && memcmp(t.s, cur_tok, cur_tkl) == 0 && !got) {
    got_code = coap_pdu_get_code(rcv);
    got = 1;
  }
  return COAP_RESPONSE_OK;
}

static void on_nack(coap_session_t *s, const coap_pdu_t *sent, const coap_nack_reason_t r, const coap_mid_t mid) {
  (void)s; (void)sent; (void)mid;
  printf("NACK sebep=%d\n", (int)r);
  if (!got) { got_code = -1; got = 1; }
}

/* RFC 7252 §3.1 option kodlaması: başlık + uzatılmış delta + uzatılmış uzunluk + değer. */
static size_t ext_len(unsigned v) { return v < 13 ? 0 : (v < 269 ? 1 : 2); }

typedef struct { uint16_t num; size_t len; const uint8_t *val; } opt_t;

static size_t opts_encoded_len(const opt_t *o, int n) {
  size_t total = 0; unsigned prev = 0;
  for (int i = 0; i < n; i++) {
    total += 1 + ext_len(o[i].num - prev) + ext_len((unsigned)o[i].len) + o[i].len;
    prev = o[i].num;
  }
  return total;
}

static void sort_opts(opt_t *o, int n) {   /* kararlı ekleme sıralaması */
  for (int i = 1; i < n; i++) {
    opt_t x = o[i]; int j = i - 1;
    while (j >= 0 && o[j].num > x.num) { o[j + 1] = o[j]; j--; }
    o[j + 1] = x;
  }
}

static const uint8_t ONE = 0x01, ONETWO[2] = {0x01, 0x02};
static char QBUF[512];

/* Sınıf 2 varyantları (attacker_a2.fuzz_options ile aynı; tekrar içeren 1 ve 4 çıkarıldı). */
static int add_fuzz(opt_t *o, int n, int i) {
  static const int KINDS[3] = {0, 2, 3};
  switch (KINDS[i % 3]) {
  case 0: o[n++] = (opt_t){100, 2, ONETWO}; break;
  case 2: for (int k = 100; k <= 106; k += 2) o[n++] = (opt_t){(uint16_t)k, 1, &ONE}; break;
  case 3: for (int k = 70; k <= 74; k += 2) o[n++] = (opt_t){(uint16_t)k, 1, &ONE}; break;
  }
  return n;
}

static coap_context_t *ctx;
static coap_session_t *ses;

static void new_token(void) { coap_session_new_token(ses, &cur_tkl, cur_tok); }

/* İsteği (token: new_token ile önceden üretilmiş) gönderir, yanıtı en çok REQ_TIMEOUT_MS bekler.
 * Döner: yanıt kodu, -1 hata/nack, -2 zaman aşımı. */
static int request(const opt_t *opts, int n) {
  coap_pdu_t *pdu = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, ses);
  if (!pdu) return -1;
  coap_add_token(pdu, cur_tkl, cur_tok);
  for (int i = 0; i < n; i++)
    if (!coap_add_option(pdu, opts[i].num, opts[i].len, opts[i].val)) { printf("OPTION_EKLENEMEDI no=%u\n", opts[i].num); }
  got = 0; got_code = 0;
  if (coap_send(ses, pdu) == COAP_INVALID_MID) return -1;
  double t0 = now();
  while (!got && (now() - t0) * 1000 < REQ_TIMEOUT_MS) coap_io_process(ctx, 50);
  return got ? got_code : -2;
}

/* İsteği tek Uri-Query dolgusuyla hedef CoAP uzunluğuna getirip gönderir:
 * 4 + token + option'lar == target (token kendi uzunluğunda). -3: doğrusal rejim dışı. */
static int request_padded(opt_t *o, int n, int target) {
  new_token();
  int qi = 0; o[n++] = (opt_t){COAP_OPTION_URI_QUERY, 13, (const uint8_t *)QBUF};
  sort_opts(o, n);
  for (int m = 0; m < n; m++) if (o[m].num == COAP_OPTION_URI_QUERY) qi = m;
  long q = (long)target - 4 - (long)cur_tkl - (long)opts_encoded_len(o, n) + 13;
  if (q < 13 || q > 268) { fprintf(stderr, "dolgu dogrusal rejim disinda: %ld\n", q); return -3; }
  memset(QBUF, 'x', (size_t)q);
  o[qi].len = (size_t)q;
  return request(o, n);
}

static void idle(double seconds) {
  double end = now() + seconds;
  while (now() < end) {
    int ms = (int)((end - now()) * 1000);
    coap_io_process(ctx, ms > 100 ? 100 : (ms < 1 ? 1 : ms));
  }
}

/* Oturum dosyasından start_ts (session_id eşleşmeli, son 60 sn içinde). */
static double wait_session(const char *path, const char *sid, int timeout_s) {
  char buf[8192], want[256];
  snprintf(want, sizeof(want), "\"session_id\": \"%s\"", sid);
  double dl = now() + timeout_s;
  while (now() < dl) {
    FILE *f = fopen(path, "r");
    if (f) {
      size_t n = fread(buf, 1, sizeof(buf) - 1, f); fclose(f); buf[n] = 0;
      char *p = strstr(buf, "\"start_ts\":");
      if (strstr(buf, want) && p) {
        double st = strtod(p + 11, NULL);
        if (st > now() - 60) return st;
      }
    }
    usleep(200000);
  }
  return -1;
}

int main(void) {
  const char *mode = envd("MODE", "nosec"), *host = envd("COAP_SERVER", "coap-server");
  const char *role = envd("ROLE", "benign"), *attack = envd("ATTACK", "");
  const char *pat = envd("BLOCK_PATTERN", ""), *sid = envd("SESSION_ID", "");
  int bs = atoi(envd("BLOCK_S", "10")), dur = atoi(envd("SESSION_DURATION_S", "120"));
  int is_dtls = !strcmp(mode, "dtls"), is_oscore = !strcmp(mode, "oscore"), is_a2 = !strcmp(role, "a2");
  int is_reject = !strcmp(attack, "reject"), is_fuzz = !strcmp(attack, "fuzzing");
  if (is_a2 && !is_reject && !is_fuzz) { fprintf(stderr, "libcoap A2 yalniz fuzzing|reject\n"); return 2; }
  if ((int)strlen(pat) * bs != dur) { fprintf(stderr, "BLOCK_PATTERN gecersiz\n"); return 2; }

  /* çizelge */
  FILE *sf = fopen(envd("SCHED_FILE", "/tmp/sched.tsv"), "r");
  if (!sf) { fprintf(stderr, "cizelge yok\n"); return 2; }
  char line[256];
  while (nrows < MAXROWS && fgets(line, sizeof(line), sf)) {
    if (line[0] == '#') continue;
    if (sscanf(line, "%d %d %lf", &obs_[nrows], &len_[nrows], &delay_[nrows]) == 3) nrows++;
  }
  fclose(sf);

  coap_startup();
  coap_set_log_level(COAP_LOG_WARN);
  coap_dtls_set_log_level(COAP_LOG_WARN);
  coap_tls_version_t *tv = coap_get_tls_library_version();
  printf("libcoap=%s tls_surumu=0x%llx rol=%s kip=%s cizelge=%d satir\n", coap_package_version(),
         tv ? (unsigned long long)tv->version : 0ULL, role, mode, nrows);

  ctx = coap_new_context(NULL);
  coap_register_response_handler(ctx, on_resp);
  coap_register_nack_handler(ctx, on_nack);

  struct addrinfo hints = {0}, *res = NULL;
  hints.ai_family = AF_INET; hints.ai_socktype = SOCK_DGRAM;
  if (getaddrinfo(host, is_dtls ? "5684" : "5683", &hints, &res) != 0) { fprintf(stderr, "adres yok\n"); return 2; }
  coap_address_t dst; coap_address_init(&dst);
  memcpy(&dst.addr.sa, res->ai_addr, res->ai_addrlen); dst.size = res->ai_addrlen;
  freeaddrinfo(res);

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
             "\"\nsender_id,hex,\"%s\"\nrecipient_id,hex,\"00\"\naead_alg,integer,10\nhkdf_alg,integer,-10\n",
             envd("OSCORE_SENDER_ID", "01"));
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
  sleep(2);   /* sunucu ayağa kalksın (aiocoap düğümüyle aynı) */

  /* simetrik ısınma (iter 13.2): coap_common.warmup_plan'ın dosyası; dört tür karışık sırada */
  const opt_t path = {COAP_OPTION_URI_PATH, 4, (const uint8_t *)"time"};
  FILE *wf = fopen(envd("WARM_FILE", ""), "r");
  if (!wf) { fprintf(stderr, "isinma plani yok\n"); return 2; }
  double tw = now(); int werr = 0, wn = 0, wk[4] = {0};
  while (fgets(line, sizeof(line), wf)) {
    int kind, idx, target;
    if (line[0] == '#' || sscanf(line, "%d %d %d", &kind, &idx, &target) != 3) continue;
    opt_t o[16]; int n = 0;
    o[n++] = path;
    if (kind == 1) n = add_fuzz(o, n, idx);
    else if (kind == 2) o[n++] = (opt_t){71, 1, &ONE};
    else if (kind == 3) o[n++] = (opt_t){COAP_OPTION_OBSERVE, 0, NULL};
    int want = kind == 2 ? COAP_RESPONSE_CODE(402) : COAP_RESPONSE_CODE(205);
    if (request_padded(o, n, target) != want) werr++; else wk[kind & 3]++;
    wn++;
  }
  fclose(wf);
  printf("ISINMA rol=%s n=%d sure=%.1fs hata=%d normal=%d fuzzing=%d reject=%d observe=%d (beklenen kodla)\n",
         role, wn, now() - tw, werr, wk[0], wk[1], wk[2], wk[3]);
  fflush(stdout);
  if (werr || !wn) { fprintf(stderr, "ISINMA HATASI: %d istek yanitsiz; oturum baslamaz\n", werr); return 2; }
  char marker[512], tmp[520];
  snprintf(marker, sizeof(marker), "%s", envd("WARM_MARKER", ""));
  snprintf(tmp, sizeof(tmp), "%s.tmp", marker);
  FILE *mf = fopen(tmp, "w");
  if (!mf) { fprintf(stderr, "isaret yazilamadi\n"); return 2; }
  fprintf(mf, "%.3f\n", now()); fclose(mf);
  if (rename(tmp, marker)) { fprintf(stderr, "isaret yazilamadi\n"); return 2; }

  double start = wait_session(envd("SESSION_FILE", ""), sid, 300);
  if (start < 0) { fprintf(stderr, "oturum dosyasi gelmedi\n"); return 2; }
  printf("oturum basladi start_ts=%.0f desen=%s\n", start, pat);
  fflush(stdout);

  int si = 0, s_sent = 0, s_resp = 0, nreq = 0, tkl_min = 99, tkl_max = 0;
  int codes[8][32]; memset(codes, 0, sizeof(codes));
  for (int j = 0; j < nrows; j++) {
    double t = now() - start;
    if (t >= dur + 1) break;
    int k = (int)(t / bs);
    char blk = (is_a2 && t >= 0 && k < (int)strlen(pat)) ? pat[k] : 'B';
    opt_t o[16]; int n = 0;
    o[n++] = path;
    if (obs_[j]) o[n++] = (opt_t){COAP_OPTION_OBSERVE, 0, NULL};
    if (blk == 'S') {
      if (is_fuzz) n = add_fuzz(o, n, si);
      else o[n++] = (opt_t){71, 1, &ONE};
      si++;
    }
    int c = request_padded(o, n, len_[j]);
    if (c == -3) return 3;
    if ((int)cur_tkl < tkl_min) tkl_min = (int)cur_tkl;
    if ((int)cur_tkl > tkl_max) tkl_max = (int)cur_tkl;
    nreq++;
    if (blk == 'S') { s_sent++; if (c >= 0) { s_resp++; codes[(c >> 5) & 7][c & 31]++; } }
    if (c >= 0) printf("[%s %c] GET /time -> %d.%02d\n", role, blk, c >> 5, c & 31);
    else printf("[%s %c] istek hatasi %d\n", role, blk, c);
    fflush(stdout);
    idle(delay_[j]);
  }
  printf("LIBCOAP_OZET rol=%s istek=%d token_uzunlugu=%d..%d S_gonderilen=%d S_yanitlanan=%d S_kodlar=",
         role, nreq, tkl_min, tkl_max, s_sent, s_resp);
  for (int a = 0; a < 8; a++) for (int b = 0; b < 32; b++) if (codes[a][b]) printf("%d.%02d:%d ", a, b, codes[a][b]);
  printf("\n"); fflush(stdout);
  coap_session_release(ses);   /* DTLS close_notify: oturum penceresinden sonra */
  idle(1.0);
  coap_free_context(ctx);
  coap_cleanup();
  for (;;) pause();   /* çıkış oturumu bozmasın (--abort-on-container-exit); capture bitirir */
}
