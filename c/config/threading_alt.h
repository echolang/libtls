/* The mutex Mbed TLS takes on Windows, where it has none of its own. c/tls.c sets the functions. */

#ifndef LIBTLS_THREADING_ALT_H
#define LIBTLS_THREADING_ALT_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

typedef SRWLOCK mbedtls_platform_mutex_t;
typedef CONDITION_VARIABLE mbedtls_platform_condition_variable_t;

#endif
