/*
 * libtls: one TLS session as bytes in and bytes out, over Mbed TLS.
 *
 * Nothing here touches a socket. The caller hands tls_read the ciphertext it
 * received, and takes the ciphertext to send with tls_take: a handshake, a
 * refused renegotiation or an alert lands there too, so the caller sends
 * what is waiting after every call.
 *
 * A session is one thread's at a time: the caller locks it. A config is
 * read by every session made from it at once, and must outlive them.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mbedtls/error.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/ssl.h"
#include "mbedtls/threading.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"

#if defined(_WIN32)
#include <windows.h>
#else
#include <pthread.h>
#endif

/* nothing now: more ciphertext has to come in first */
#define TLS_AGAIN (-1)

/* the peer said goodbye: a clean end */
#define TLS_END (-2)

/* failed for good. *code says why */
#define TLS_FAILED (-3)

#define MAX_PROTOCOLS 8

/* failures of this file, outside Mbed TLS's range */
#define E_NO_CERTIFICATE (-0x10001)
#define E_PROTOCOLS (-0x10002)

/* what a config failed on: `Part` in src/error.eco */
#define PART_SETUP 0
#define PART_CERTIFICATE 1
#define PART_KEY 2
#define PART_MISMATCH 3
#define PART_PROTOCOLS 4

typedef struct tls_config {
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cert;
    mbedtls_x509_crt roots;
    mbedtls_pk_context key;
    char *protocols;
    const char *list[MAX_PROTOCOLS + 1];
} tls_config;

typedef struct tls_session {
    mbedtls_ssl_context ssl;

    /* the ciphertext tls_read was given, while it runs */
    const uint8_t *in;
    size_t in_len;

    /* ciphertext to send */
    uint8_t *out;
    size_t out_len;
} tls_session;

#if defined(_WIN32)

static int win_ok(mbedtls_platform_mutex_t *m)
{
    InitializeSRWLock(m);
    return 0;
}

static void win_gone(mbedtls_platform_mutex_t *m)
{
    (void)m;
}

static int win_lock(mbedtls_platform_mutex_t *m)
{
    AcquireSRWLockExclusive(m);
    return 0;
}

static int win_unlock(mbedtls_platform_mutex_t *m)
{
    ReleaseSRWLockExclusive(m);
    return 0;
}

static int win_cond_ok(mbedtls_platform_condition_variable_t *c)
{
    InitializeConditionVariable(c);
    return 0;
}

static void win_cond_gone(mbedtls_platform_condition_variable_t *c)
{
    (void)c;
}

static int win_signal(mbedtls_platform_condition_variable_t *c)
{
    WakeConditionVariable(c);
    return 0;
}

static int win_broadcast(mbedtls_platform_condition_variable_t *c)
{
    WakeAllConditionVariable(c);
    return 0;
}

static int win_wait(mbedtls_platform_condition_variable_t *c, mbedtls_platform_mutex_t *m)
{
    return SleepConditionVariableSRW(c, m, INFINITE, 0) ? 0 : MBEDTLS_ERR_THREADING_USAGE_ERROR;
}

#endif

static psa_status_t g_ready = PSA_ERROR_BAD_STATE;

static void start(void)
{
#if defined(_WIN32)
    mbedtls_threading_set_alt(win_ok, win_gone, win_lock, win_unlock, win_cond_ok, win_cond_gone, win_signal, win_broadcast, win_wait);
#endif
    g_ready = psa_crypto_init();
}

#if defined(_WIN32)
static INIT_ONCE g_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK start_once(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    (void)param;
    (void)ctx;
    start();
    return TRUE;
}

#else
static pthread_once_t g_once = PTHREAD_ONCE_INIT;
#endif

static int ready(void)
{
#if defined(_WIN32)
    InitOnceExecuteOnce(&g_once, start_once, NULL, NULL);
#else
    pthread_once(&g_once, start);
#endif
    return (int)g_ready;
}

/* the sentence for a code into buf, terminated; returns its length */
int32_t tls_error_text(int32_t code, char *buf, int32_t len)
{
    const char *own = code == E_NO_CERTIFICATE ? "there is no certificate in it"
                      : code == E_PROTOCOLS    ? "too many, or one that is empty or too long"
                                               : NULL;

    if (buf == NULL || len <= 0) {
        return 0;
    }

    if (own != NULL) {
        snprintf(buf, (size_t)len, "%s", own);
    } else {
        mbedtls_strerror(code, buf, (size_t)len);
    }

    return (int32_t)strlen(buf);
}

/* overwrite a secret before its memory is let go, in a way the compiler keeps */
void tls_wipe(uint8_t *buf, int64_t len)
{
    if (len > 0) {
        mbedtls_platform_zeroize(buf, (size_t)len);
    }
}

void tls_config_free(tls_config *c)
{
    if (c == NULL) {
        return;
    }

    mbedtls_ssl_config_free(&c->conf);
    mbedtls_x509_crt_free(&c->cert);
    mbedtls_x509_crt_free(&c->roots);
    mbedtls_pk_free(&c->key);
    free(c->protocols);
    free(c);
}

/* c, or on a failure NULL: rc goes into *code and c is freed */
static tls_config *finished(tls_config *c, int rc, int32_t *code)
{
    if (rc != 0) {
        *code = rc;
        tls_config_free(c);
        return NULL;
    }

    return c;
}

static tls_config *config_new(int endpoint, int32_t *code)
{
    tls_config *c;
    int rc = ready();

    if (rc != 0) {
        *code = rc;
        return NULL;
    }

    c = calloc(1, sizeof *c);
    if (c == NULL) {
        *code = MBEDTLS_ERR_SSL_ALLOC_FAILED;
        return NULL;
    }

    mbedtls_ssl_config_init(&c->conf);
    mbedtls_x509_crt_init(&c->cert);
    mbedtls_x509_crt_init(&c->roots);
    mbedtls_pk_init(&c->key);

    rc = mbedtls_ssl_config_defaults(&c->conf, endpoint, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    return finished(c, rc, code);
}

/* protocols: ALPN names, comma separated, in the order preferred; empty for none */
static int set_protocols(tls_config *c, const char *protocols)
{
    char *at;
    int n = 0;

    if (protocols == NULL || protocols[0] == '\0') {
        return 0;
    }

    c->protocols = malloc(strlen(protocols) + 1);
    if (c->protocols == NULL) {
        return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    }

    strcpy(c->protocols, protocols);
    at = c->protocols;

    while (at != NULL) {
        if (n == MAX_PROTOCOLS) {
            return E_PROTOCOLS;
        }

        c->list[n++] = at;
        at = strchr(at, ',');
        if (at != NULL) {
            *at++ = '\0';
        }
    }

    /* the list ends with the NULL calloc left; an empty name or one too long is refused here */
    return mbedtls_ssl_conf_alpn_protocols(&c->conf, c->list) == 0 ? 0 : E_PROTOCOLS;
}

/* mbedtls_x509_crt_parse and mbedtls_pk_parse_key take PEM with its terminating NUL counted, so both are C strings here.
 * On a failure *part is what it was about and *code says why */
tls_config *tls_server_config(const char *cert, const char *key, const char *protocols, int32_t *part, int32_t *code)
{
    tls_config *c = config_new(MBEDTLS_SSL_IS_SERVER, code);
    int rc;

    *part = PART_SETUP;

    if (c == NULL) {
        return NULL;
    }

    *part = PART_CERTIFICATE;

    /* above 0 is how many certificates of the chain did not parse: a chain with a hole is no chain */
    rc = mbedtls_x509_crt_parse(&c->cert, (const unsigned char *)cert, strlen(cert) + 1);
    if (rc > 0) {
        rc = MBEDTLS_ERR_X509_INVALID_FORMAT;
    }

    if (rc == 0 && c->cert.raw.p == NULL) {
        rc = E_NO_CERTIFICATE;
    }

    if (rc == 0) {
        *part = PART_KEY;
        rc = mbedtls_pk_parse_key(&c->key, (const unsigned char *)key, strlen(key) + 1, NULL, 0);
    }

    if (rc == 0 && mbedtls_pk_check_pair(&c->cert.pk, &c->key) != 0) {
        *part = PART_MISMATCH;
        rc = MBEDTLS_ERR_PK_BAD_INPUT_DATA;
    }

    if (rc == 0) {
        *part = PART_SETUP;
        rc = mbedtls_ssl_conf_own_cert(&c->conf, &c->cert, &c->key);
    }

    if (rc == 0) {
        rc = set_protocols(c, protocols);
        *part = rc == E_PROTOCOLS ? PART_PROTOCOLS : PART_SETUP;
    }

    return finished(c, rc, code);
}

/* a client that trusts the certificates in roots, and nothing else */
tls_config *tls_client_config(const char *roots, const char *protocols, int32_t *part, int32_t *code)
{
    tls_config *c = config_new(MBEDTLS_SSL_IS_CLIENT, code);
    int rc;

    *part = PART_SETUP;

    if (c == NULL) {
        return NULL;
    }

    *part = PART_CERTIFICATE;

    /* a root of a kind this build does not know is skipped, as any store has some; none at all is not */
    rc = mbedtls_x509_crt_parse(&c->roots, (const unsigned char *)roots, strlen(roots) + 1);
    if (rc >= 0) {
        rc = c->roots.raw.p != NULL ? 0 : E_NO_CERTIFICATE;
    }

    if (rc == 0) {
        mbedtls_ssl_conf_ca_chain(&c->conf, &c->roots, NULL);
        mbedtls_ssl_conf_authmode(&c->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        rc = set_protocols(c, protocols);
        *part = rc == E_PROTOCOLS ? PART_PROTOCOLS : PART_SETUP;
    }

    return finished(c, rc, code);
}

static int take_in(void *ctx, unsigned char *buf, size_t len)
{
    tls_session *s = ctx;

    if (s->in_len == 0) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }

    if (len > s->in_len) {
        len = s->in_len;
    }

    memcpy(buf, s->in, len);
    s->in += len;
    s->in_len -= len;
    return (int)len;
}

static int put_out(void *ctx, const unsigned char *buf, size_t len)
{
    tls_session *s = ctx;
    uint8_t *more = realloc(s->out, s->out_len + len);

    if (more == NULL) {
        return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    }

    s->out = more;
    memcpy(s->out + s->out_len, buf, len);
    s->out_len += len;
    return (int)len;
}

void tls_free(tls_session *s)
{
    if (s == NULL) {
        return;
    }

    mbedtls_ssl_free(&s->ssl);
    free(s->out);
    free(s);
}

/* host is whom a client expects the certificate to name; empty on a server */
tls_session *tls_new(const tls_config *c, const char *host, int32_t *code)
{
    tls_session *s = calloc(1, sizeof *s);
    int rc;

    if (s == NULL) {
        *code = MBEDTLS_ERR_SSL_ALLOC_FAILED;
        return NULL;
    }

    mbedtls_ssl_init(&s->ssl);
    rc = mbedtls_ssl_setup(&s->ssl, &c->conf);
    if (rc == 0 && host[0] != '\0') {
        rc = mbedtls_ssl_set_hostname(&s->ssl, host);
    }

    if (rc != 0) {
        *code = rc;
        tls_free(s);
        return NULL;
    }

    mbedtls_ssl_set_bio(&s->ssl, s, put_out, take_in, NULL);
    return s;
}

static int32_t outcome(int rc, int32_t *code)
{
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
        return TLS_AGAIN;
    }

    if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
        return TLS_END;
    }

    *code = rc;
    return TLS_FAILED;
}

/* the handshake over in[0..*len]: 0 when done, or TLS_*. *len becomes what is left of in */
int32_t tls_handshake(tls_session *s, const uint8_t *in, int64_t *len, int32_t *code)
{
    int rc;

    s->in = in;
    s->in_len = (size_t)*len;

    rc = mbedtls_ssl_handshake(&s->ssl);

    *len = (int64_t)s->in_len;
    s->in = NULL;
    s->in_len = 0;
    return rc == 0 ? 0 : outcome(rc, code);
}

/* plaintext out of in[0..*len] into buf: how many bytes, or TLS_*. *len becomes what is left of in */
int32_t tls_read(tls_session *s, const uint8_t *in, int64_t *len, uint8_t *buf, int64_t room, int32_t *code)
{
    int rc;

    /* no room reads nothing, which below means a record with nothing in it */
    if (room <= 0) {
        return TLS_AGAIN;
    }

    s->in = in;
    s->in_len = (size_t)*len;

    /*
     * Neither is an end: a new ticket is news, and this keeps none; 0 is a record with nothing in
     * it, which a peer may send as padding (take_in never answers 0, Mbed TLS's other reason).
     * After a warning it asks for more with some of in left, which the caller would take for used up.
     */
    do {
        rc = mbedtls_ssl_read(&s->ssl, buf, (size_t)room);
    } while (rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET || rc == 0
             || (rc == MBEDTLS_ERR_SSL_WANT_READ && s->in_len > 0));

    *len = (int64_t)s->in_len;
    s->in = NULL;
    s->in_len = 0;

    return rc > 0 ? rc : outcome(rc, code);
}

/* one record of buf encrypted: how many bytes of it, or TLS_* */
int32_t tls_write(tls_session *s, const uint8_t *buf, int64_t len, int32_t *code)
{
    int rc = mbedtls_ssl_write(&s->ssl, buf, (size_t)len);

    return rc >= 0 ? rc : outcome(rc, code);
}

/* say goodbye, once a handshake is done */
void tls_goodbye(tls_session *s)
{
    (void)mbedtls_ssl_close_notify(&s->ssl);
}

/* 1 when a read has plaintext, or a whole message, that is in the session already */
int32_t tls_pending(const tls_session *s)
{
    return mbedtls_ssl_check_pending(&s->ssl);
}

/* how much ciphertext waits to be sent */
int64_t tls_waiting(const tls_session *s)
{
    return (int64_t)s->out_len;
}

/* move all of it into buf, which has room for tls_waiting bytes. The buffer is let go, so an idle session holds none */
void tls_take(tls_session *s, uint8_t *buf)
{
    memcpy(buf, s->out, s->out_len);
    free(s->out);
    s->out = NULL;
    s->out_len = 0;
}

/* 12 or 13 once the handshake is done */
int32_t tls_version(const tls_session *s)
{
    return mbedtls_ssl_get_version_number(&s->ssl) == MBEDTLS_SSL_VERSION_TLS1_3 ? 13 : 12;
}

/* the ALPN protocol agreed on, or NULL */
const char *tls_protocol(const tls_session *s)
{
    return mbedtls_ssl_get_alpn_protocol(&s->ssl);
}

/* only this version, 12 or 13. For a config no session uses yet */
void tls_only_version(tls_config *c, int32_t version)
{
    mbedtls_ssl_protocol_version v = version == 13 ? MBEDTLS_SSL_VERSION_TLS1_3 : MBEDTLS_SSL_VERSION_TLS1_2;

    mbedtls_ssl_conf_min_tls_version(&c->conf, v);
    mbedtls_ssl_conf_max_tls_version(&c->conf, v);
}
