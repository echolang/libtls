/*
 * What a peer may send and libtls never does: records made with Mbed TLS's own internals.
 * s is a session of c/tls.c, whose first member is the Mbed TLS context.
 */

#include <stdint.h>

#include "ssl_misc.h"

/* the warning that a renegotiation nobody asked for is refused */
int32_t tls_peer_warn(void *s)
{
    return mbedtls_ssl_send_alert_message(s, MBEDTLS_SSL_ALERT_LEVEL_WARNING, MBEDTLS_SSL_ALERT_MSG_NO_RENEGOTIATION);
}

/* a ClientHello with nothing in it, which asks a TLS 1.2 server to renegotiate */
int32_t tls_peer_renegotiate(void *s)
{
    mbedtls_ssl_context *ssl = s;

    ssl->out_msgtype = MBEDTLS_SSL_MSG_HANDSHAKE;
    ssl->out_msglen = 4;
    ssl->out_msg[0] = MBEDTLS_SSL_HS_CLIENT_HELLO;
    ssl->out_msg[1] = 0;
    ssl->out_msg[2] = 0;
    ssl->out_msg[3] = 0;
    return mbedtls_ssl_write_record(ssl, 1);
}
