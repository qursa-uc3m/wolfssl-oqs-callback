#ifndef WOQS_H
#define WOQS_H

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/cryptocb.h>

#if !defined(WOLF_CRYPTO_CB) || !defined(WOLFSSL_HAVE_MLKEM)
#error "Build wolfSSL with --enable-cryptocb --enable-mlkem"
#endif

/* The default wolfSSL build uses anonymous unions inside wc_CryptoInfo.
 * Strict C99 would silently change the offsets of the KEM arguments. */
#ifndef HAVE_ANONYMOUS_INLINE_AGGREGATES
#error "Compile the adapter and wolfSSL with matching C11 callback layouts"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Register with wc_CryptoCb_RegisterDevice. No private state or logging.
 * Unrelated operations return CRYPTOCB_UNAVAILABLE for normal dispatch. */
int woqs_mlkem_cb(int dev_id, wc_CryptoInfo *info, void *ctx);

#ifdef __cplusplus
}
#endif
#endif
