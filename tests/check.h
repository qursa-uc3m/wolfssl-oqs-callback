#ifndef WOQS_CHECK_H
#define WOQS_CHECK_H
#include "woqs.h"
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <oqs/oqs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Keep checks active in Release builds. */
#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #expr); \
    exit(EXIT_FAILURE); \
} } while (0)

struct counts { unsigned keygen, encaps, decaps; };

/* Count successful calls only. Native fallback would also produce a
 * valid shared secret, so comparing secrets alone is insufficient. */
static int counted(int dev, wc_CryptoInfo *info, void *ctx)
{
    struct counts *c = ctx;
    int rc = woqs_mlkem_cb(dev, info, NULL);
    if (rc == 0) {
        switch (info->pk.type) {
        case WC_PK_TYPE_PQC_KEM_KEYGEN: c->keygen++; break;
        case WC_PK_TYPE_PQC_KEM_ENCAPS: c->encaps++; break;
        case WC_PK_TYPE_PQC_KEM_DECAPS: c->decaps++; break;
        default: CHECK(0);
        }
    }
    return rc;
}
#endif
