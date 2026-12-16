#include "check.h"

/* Short in-process TLS records. No network permissions or test ports. */
struct pipe_buf { char data[16384]; int used; };

static int send_bytes(WOLFSSL *ssl, char *src, int len, void *ctx)
{
    struct pipe_buf *p = ctx;
    (void)ssl;
    CHECK(len >= 0 && len <= (int)sizeof(p->data) - p->used);
    memcpy(p->data + p->used, src, (size_t)len);
    p->used += len;
    return len;
}

static int recv_bytes(WOLFSSL *ssl, char *dst, int len, void *ctx)
{
    struct pipe_buf *p = ctx;
    (void)ssl;
    if (p->used == 0)
        return WOLFSSL_CBIO_ERR_WANT_READ;
    CHECK(len >= 0);
    if (len > p->used)
        len = p->used;
    memcpy(dst, p->data, (size_t)len);
    p->used -= len;
    memmove(p->data, p->data + len, (size_t)p->used);
    return len;
}

static int step(WOLFSSL *ssl, int client)
{
    int rc = client ? wolfSSL_connect(ssl) : wolfSSL_accept(ssl);
    if (rc == WOLFSSL_SUCCESS)
        return 1;
    int err = wolfSSL_get_error(ssl, rc);
    if (err != WOLFSSL_ERROR_WANT_READ && err != WOLFSSL_ERROR_WANT_WRITE) {
        fprintf(stderr, "%s handshake error %d\n", client ? "client" : "server", err);
        exit(EXIT_FAILURE);
    }
    return 0;
}

static void handshake(const char *cert, const char *key, int group, const char *name)
{
    struct counts client = {0}, server = {0};
    struct pipe_buf to_server = {0}, to_client = {0};
    int connected = 0, accepted = 0;
    char data[4];
    CHECK(wc_CryptoCb_RegisterDevice(1, counted, &client) == 0);
    CHECK(wc_CryptoCb_RegisterDevice(2, counted, &server) == 0);

    WOLFSSL_CTX *cc = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    WOLFSSL_CTX *sc = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    CHECK(cc && sc);
    wolfSSL_CTX_SetIOSend(cc, send_bytes);
    wolfSSL_CTX_SetIORecv(cc, recv_bytes);
    wolfSSL_CTX_SetIOSend(sc, send_bytes);
    wolfSSL_CTX_SetIORecv(sc, recv_bytes);
    CHECK(wolfSSL_CTX_SetDevId(cc, 1) == WOLFSSL_SUCCESS);
    CHECK(wolfSSL_CTX_SetDevId(sc, 2) == WOLFSSL_SUCCESS);
    CHECK(wolfSSL_CTX_set_groups(cc, &group, 1) == WOLFSSL_SUCCESS);
    CHECK(wolfSSL_CTX_set_groups(sc, &group, 1) == WOLFSSL_SUCCESS);
    wolfSSL_CTX_set_verify(cc, WOLFSSL_VERIFY_PEER, NULL);
    CHECK(wolfSSL_CTX_load_verify_locations(cc, cert, NULL) == WOLFSSL_SUCCESS);
    CHECK(wolfSSL_CTX_use_certificate_file(sc, cert, WOLFSSL_FILETYPE_PEM) == WOLFSSL_SUCCESS);
    CHECK(wolfSSL_CTX_use_PrivateKey_file(sc, key, WOLFSSL_FILETYPE_PEM) == WOLFSSL_SUCCESS);

    WOLFSSL *c = wolfSSL_new(cc), *s = wolfSSL_new(sc);
    CHECK(c && s);
    CHECK(wolfSSL_check_domain_name(c, "localhost") == WOLFSSL_SUCCESS);
    wolfSSL_SetIOReadCtx(c, &to_client);
    wolfSSL_SetIOWriteCtx(c, &to_server);
    wolfSSL_SetIOReadCtx(s, &to_server);
    wolfSSL_SetIOWriteCtx(s, &to_client);
    CHECK(wolfSSL_UseKeyShare(c, (word16)group) == WOLFSSL_SUCCESS);
    for (int i = 0; i < 100 && !(connected && accepted); ++i) {
        if (!connected)
            connected = step(c, 1);
        if (!accepted)
            accepted = step(s, 0);
    }
    CHECK(connected && accepted);
    CHECK(wolfSSL_get_curve_name(c) && strcmp(wolfSSL_get_curve_name(c), name) == 0);
    CHECK(client.keygen == 1 && client.decaps == 1 && client.encaps == 0);
    CHECK(server.encaps == 1 && server.keygen == 0 && server.decaps == 0);
    CHECK(wolfSSL_write(c, "ping", 4) == 4);
    CHECK(wolfSSL_read(s, data, sizeof(data)) == 4 && memcmp(data, "ping", 4) == 0);
    printf("%s %s: client keygen + decaps, server encaps, data OK\n",
           wolfSSL_get_version(c), name);

    wolfSSL_free(c);
    wolfSSL_free(s);
    wolfSSL_CTX_free(cc);
    wolfSSL_CTX_free(sc);
    wc_CryptoCb_UnRegisterDevice(1);
    wc_CryptoCb_UnRegisterDevice(2);
}

int main(int argc, char **argv)
{
    CHECK(argc == 3);
    CHECK(wolfSSL_Init() == WOLFSSL_SUCCESS);
    OQS_init();
    handshake(argv[1], argv[2], WOLFSSL_ML_KEM_768, "ML_KEM_768");
    handshake(argv[1], argv[2], WOLFSSL_SECP256R1MLKEM768, "SecP256r1MLKEM768");
    OQS_destroy();
    wolfSSL_Cleanup();
    return 0;
}
