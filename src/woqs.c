#include "woqs.h"
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <oqs/oqs.h>

static const char *kem_name(int type)
{
    switch (type) {
    case WC_ML_KEM_512:  return OQS_KEM_alg_ml_kem_512;
    case WC_ML_KEM_768:  return OQS_KEM_alg_ml_kem_768;
    case WC_ML_KEM_1024: return OQS_KEM_alg_ml_kem_1024;
    default: return NULL;
    }
}

/* wolfCrypt owns the key. Its encode/decode helpers do not re-enter the
 * keygen/encaps/decaps callback. Never redirect a failed ML-KEM request
 * to the native implementation. */
static int exchange(wc_CryptoInfo *info, MlKemKey *key, const OQS_KEM *kem)
{
    byte pk[WC_ML_KEM_MAX_PUBLIC_KEY_SIZE];
    byte sk[WC_ML_KEM_MAX_PRIVATE_KEY_SIZE];
    byte coins[WC_ML_KEM_MAKEKEY_RAND_SZ];
    word32 plen, slen, clen;
    int rc = BAD_STATE_E;

    if (wc_MlKemKey_PublicKeySize(key, &plen) ||
        wc_MlKemKey_PrivateKeySize(key, &slen) ||
        wc_MlKemKey_CipherTextSize(key, &clen) ||
        plen > sizeof(pk) || slen > sizeof(sk) ||
        plen != kem->length_public_key || slen != kem->length_secret_key ||
        clen != kem->length_ciphertext ||
        WC_ML_KEM_SS_SZ != kem->length_shared_secret ||
        sizeof(coins) != kem->length_keypair_seed ||
        WC_ML_KEM_ENC_RAND_SZ != kem->length_encaps_seed)
        return BAD_STATE_E;

    /* Use the caller's RNG without changing liboqs's global RNG settings. */
    switch (info->pk.type) {
    case WC_PK_TYPE_PQC_KEM_KEYGEN:
        if (!info->pk.pqc_kem_kg.rng)
            return BAD_FUNC_ARG;
        rc = wc_RNG_GenerateBlock(info->pk.pqc_kem_kg.rng, coins, sizeof(coins));
        if (rc == 0) {
            rc = OQS_KEM_keypair_derand(kem, pk, sk, coins) == OQS_SUCCESS
                ? wc_MlKemKey_DecodePrivateKey(key, sk, slen) : BAD_STATE_E;
        }
        break;

    case WC_PK_TYPE_PQC_KEM_ENCAPS:
        if (!info->pk.pqc_encaps.rng || !info->pk.pqc_encaps.ciphertext ||
            !info->pk.pqc_encaps.sharedSecret ||
            info->pk.pqc_encaps.ciphertextLen != clen ||
            info->pk.pqc_encaps.sharedSecretLen != WC_ML_KEM_SS_SZ)
            return BAD_FUNC_ARG;
        rc = wc_MlKemKey_EncodePublicKey(key, pk, plen);
        if (rc == 0)
            rc = wc_RNG_GenerateBlock(info->pk.pqc_encaps.rng, coins,
                                      WC_ML_KEM_ENC_RAND_SZ);
        if (rc == 0 && OQS_KEM_encaps_derand(kem, info->pk.pqc_encaps.ciphertext,
                info->pk.pqc_encaps.sharedSecret, pk, coins) != OQS_SUCCESS)
            rc = BAD_STATE_E;
        break;

    case WC_PK_TYPE_PQC_KEM_DECAPS:
        if (!info->pk.pqc_decaps.ciphertext || !info->pk.pqc_decaps.sharedSecret ||
            info->pk.pqc_decaps.ciphertextLen != clen ||
            info->pk.pqc_decaps.sharedSecretLen != WC_ML_KEM_SS_SZ)
            return BAD_FUNC_ARG;
        rc = wc_MlKemKey_EncodePrivateKey(key, sk, slen);
        if (rc == 0 && OQS_KEM_decaps(kem, info->pk.pqc_decaps.sharedSecret,
                info->pk.pqc_decaps.ciphertext, sk) != OQS_SUCCESS)
            rc = BAD_STATE_E;
        break;
    }
    OQS_MEM_cleanse(coins, sizeof(coins));
    OQS_MEM_cleanse(sk, sizeof(sk));
    return rc;
}

int woqs_mlkem_cb(int dev_id, wc_CryptoInfo *info, void *ctx)
{
    MlKemKey *key;
    const char *name;
    OQS_KEM *kem;
    int rc;
    (void)dev_id;
    (void)ctx;
    if (!info)
        return BAD_FUNC_ARG;
    if (info->algo_type != WC_ALGO_TYPE_PK)
        return CRYPTOCB_UNAVAILABLE;
    switch (info->pk.type) {
    case WC_PK_TYPE_PQC_KEM_KEYGEN:
        if (info->pk.pqc_kem_kg.type != WC_PQC_KEM_TYPE_MLKEM)
            return CRYPTOCB_UNAVAILABLE;
        key = info->pk.pqc_kem_kg.key;
        break;
    case WC_PK_TYPE_PQC_KEM_ENCAPS:
        if (info->pk.pqc_encaps.type != WC_PQC_KEM_TYPE_MLKEM)
            return CRYPTOCB_UNAVAILABLE;
        key = info->pk.pqc_encaps.key;
        break;
    case WC_PK_TYPE_PQC_KEM_DECAPS:
        if (info->pk.pqc_decaps.type != WC_PQC_KEM_TYPE_MLKEM)
            return CRYPTOCB_UNAVAILABLE;
        key = info->pk.pqc_decaps.key;
        break;
    default:
        return CRYPTOCB_UNAVAILABLE;
    }
    if (!key || !(name = kem_name(key->type)))
        return BAD_FUNC_ARG;
    kem = OQS_KEM_new(name);
    if (!kem)
        return BAD_STATE_E;
    rc = exchange(info, key, kem);
    OQS_KEM_free(kem);
    return rc;
}
