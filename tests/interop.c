#include "check.h"

enum { DEVICE = 17 };
static struct counts calls;

static void round_trip(int type, int client, int server, WC_RNG *rng)
{
    MlKemKey alice, bob;
    byte pk[WC_ML_KEM_MAX_PUBLIC_KEY_SIZE], ct[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE];
    byte a[WC_ML_KEM_SS_SZ], b[WC_ML_KEM_SS_SZ];
    word32 plen, clen;

    memset(&calls, 0, sizeof(calls));
    CHECK(wc_MlKemKey_Init(&alice, type, NULL, client) == 0);
    CHECK(wc_MlKemKey_Init(&bob, type, NULL, server) == 0);
    CHECK(wc_MlKemKey_MakeKey(&alice, rng) == 0);
    CHECK(wc_MlKemKey_PublicKeySize(&alice, &plen) == 0);
    CHECK(wc_MlKemKey_EncodePublicKey(&alice, pk, plen) == 0);
    CHECK(wc_MlKemKey_DecodePublicKey(&bob, pk, plen) == 0);
    CHECK(wc_MlKemKey_CipherTextSize(&bob, &clen) == 0);
    CHECK(wc_MlKemKey_Encapsulate(&bob, ct, b, rng) == 0);
    CHECK(wc_MlKemKey_Decapsulate(&alice, a, ct, clen) == 0);
    CHECK(memcmp(a, b, sizeof(a)) == 0);
    CHECK(calls.keygen == (client == DEVICE));
    CHECK(calls.encaps == (server == DEVICE));
    CHECK(calls.decaps == (client == DEVICE));

    /* FIPS 203 implicit rejection returns a different secret. */
    ct[0] ^= 1;
    CHECK(wc_MlKemKey_Decapsulate(&alice, a, ct, clen) == 0);
    CHECK(memcmp(a, b, sizeof(a)) != 0);
    CHECK(calls.decaps == 2u * (client == DEVICE));
    CHECK(wc_MlKemKey_Free(&bob) == 0);
    CHECK(wc_MlKemKey_Free(&alice) == 0);
    printf("type=%d client=%s server=%s OK\n", type,
           client == DEVICE ? "liboqs" : "native",
           server == DEVICE ? "liboqs" : "native");
}

static void dispatch(void)
{
    wc_CryptoInfo info = {0};
    MlKemKey key;
    CHECK(woqs_mlkem_cb(DEVICE, NULL, NULL) == BAD_FUNC_ARG);
    CHECK(woqs_mlkem_cb(DEVICE, &info, NULL) == CRYPTOCB_UNAVAILABLE);
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_PQC_KEM_ENCAPS;
    info.pk.pqc_encaps.type = WC_PQC_KEM_TYPE_MLKEM;
    CHECK(woqs_mlkem_cb(DEVICE, &info, NULL) == BAD_FUNC_ARG);
    CHECK(wc_MlKemKey_Init(&key, WC_ML_KEM_768, NULL, DEVICE) == 0);
    info.pk.pqc_encaps.key = &key;
    CHECK(woqs_mlkem_cb(DEVICE, &info, NULL) == BAD_FUNC_ARG);
    CHECK(wc_MlKemKey_Free(&key) == 0);
}

int main(void)
{
    WC_RNG rng;
    const int types[] = { WC_ML_KEM_512, WC_ML_KEM_768, WC_ML_KEM_1024 };
    CHECK(wolfSSL_Init() == WOLFSSL_SUCCESS);
    OQS_init();
    CHECK(wc_InitRng(&rng) == 0);
    CHECK(wc_CryptoCb_RegisterDevice(DEVICE, counted, &calls) == 0);
    dispatch();
    for (size_t i = 0; i < sizeof(types)/sizeof(types[0]); ++i) {
        round_trip(types[i], DEVICE, INVALID_DEVID, &rng);
        round_trip(types[i], INVALID_DEVID, DEVICE, &rng);
        round_trip(types[i], DEVICE, DEVICE, &rng);
    }
    wc_CryptoCb_UnRegisterDevice(DEVICE);
    wc_FreeRng(&rng);
    OQS_destroy();
    wolfSSL_Cleanup();
    return 0;
}
