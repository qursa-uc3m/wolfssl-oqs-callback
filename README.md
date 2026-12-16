# ML-KEM through a wolfCrypt callback

Use **liboqs** for ML-KEM key generation, encapsulation and decapsulation in an upstream **wolfSSL** build. The adapter is [one C file](src/woqs.c) with [one public function](include/woqs.h). It needs no wolfSSL source patches, network service or global RNG override.

The useful experiment is to change one endpoint at a time. A native wolfCrypt peer and a liboqs-backed peer should derive the same secret. A successful handshake alone cannot tell you which implementation ran, so the tests also count successful calls on each side.

| Operation | TLS 1.3 endpoint | liboqs call |
|---|---|---|
| Generate the key share | Client | `OQS_KEM_keypair_derand` |
| Encapsulate to the client public key | Server | `OQS_KEM_encaps_derand` |
| Recover the shared secret | Client | `OQS_KEM_decaps` |

wolfSSL owns the handshake, certificates, signatures, key storage and the elliptic-curve part of hybrid groups. The adapter supplies fresh randomness from the caller's `WC_RNG` to the two `_derand` functions. Only the ML-KEM implementation changes.

## Run the tests

Tested on Linux x86-64 with wolfSSL **5.9.4** and liboqs **0.17.0**. Start in the repository root with a C11 compiler, CMake 3.20+, Git, Autotools, pkg-config and the OpenSSL command-line tool.

```sh
# Debian or Ubuntu
sudo apt install build-essential git autoconf automake libtool cmake pkg-config openssl

./scripts/build-deps.sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build -V
```

The [dependency script](scripts/build-deps.sh) verifies both Git revisions and installs under `.deps/local`. Set `JOBS=2` to limit parallel builds. To use your own compatible installations, skip the script in a fresh checkout and set `PKG_CONFIG_PATH` for `wolfssl.pc` and `liboqs.pc`. Use matching wolfSSL headers and binaries. The tested configuration enables `--enable-cryptocb --enable-mlkem --enable-tls-mlkem-standalone` and builds all three ML-KEM parameter sets in liboqs.

| Test | What must pass |
|---|---|
| [interop](tests/interop.c) | ML-KEM-512, 768 and 1024 with the adapter on the client, server or both. Nine exchanges check secrets, callback counts and implicit rejection of a modified ciphertext. |
| [tls13](tests/handshake.c) | Two in-memory handshakes with `ML_KEM_768` and `SecP256r1MLKEM768`. Each verifies the peer and group, checks the three callbacks and sends application data. |

The TLS test creates a temporary self-signed P-256 certificate for localhost and deletes it on exit. OpenSSL generates the test credential. wolfSSL performs the handshake.

## Use it in an application

Link the CMake target `woqs` with `add_subdirectory`, or compile `src/woqs.c` with `-Iinclude` and the flags from `pkg-config --cflags --libs wolfssl liboqs`.

Initialize wolfSSL and liboqs once with `wolfSSL_Init()` and `OQS_init()`. Choose an unused application device ID. This example registers the callback and attaches it to one existing context before `wolfSSL_new()`.

```c
#include <woqs.h>
#include <wolfssl/ssl.h>
#include <oqs/oqs.h>

int enable_oqs(WOLFSSL_CTX *ctx, int device_id)
{
    if (wc_CryptoCb_RegisterDevice(device_id, woqs_mlkem_cb, NULL) != 0)
        return 0;
    if (wolfSSL_CTX_SetDevId(ctx, device_id) != WOLFSSL_SUCCESS) {
        wc_CryptoCb_UnRegisterDevice(device_id);
        return 0;
    }
    return 1;
}
```

- Check the return value. Register each ID once. Further contexts can share that ID through `wolfSSL_CTX_SetDevId`. Leave a context unbound for the native control.
- Select an ML-KEM group explicitly for a controlled comparison. See the [complete handshake test](tests/handshake.c) for group selection and the [counting wrapper](tests/check.h) for verifying dispatch.
- Free the associated sessions and contexts before calling `wc_CryptoCb_UnRegisterDevice(device_id)`. After all users finish, call `OQS_destroy()` and `wolfSSL_Cleanup()`. Keep registration and teardown outside concurrent operations.

## Scope and limitations

- The callback returns `CRYPTOCB_UNAVAILABLE` for unrelated operations so wolfCrypt can process them. A dispatched ML-KEM request with an unsupported key, missing liboqs implementation or failed conversion returns an error. The adapter adds no new TLS group IDs.
- The adapter converts encoded key material for each operation. Private key bytes exist in host memory. Temporary private-key and randomness buffers are cleared before returning. Allow roughly 5 KiB for the adapter's stack buffers with all sizes enabled, plus the underlying libraries.
- Build with matching callback layouts. Strict C99 can change the layout of `wc_CryptoInfo` relative to a C11 wolfSSL build. The header rejects that configuration.
- This is a research example. The tests cover the specified Linux configuration. They do not establish production readiness, embedded resource limits, performance or certification.

## Background

wolfSSL documents its [earlier built-in liboqs integration](https://www.wolfssl.com/documentation/manuals/wolfssl/appendix09.html). Its [ML-KEM callback](https://github.com/wolfSSL/wolfssl-examples/tree/master/pq/ml_kem_cryptocb) and [TLS 1.3 example](https://github.com/wolfSSL/wolfssl-examples/tree/master/pq/tls_cryptocb) demonstrate dispatch back to native wolfCrypt. The contribution here is the external liboqs backend and the interoperability checks.

This project grew out of the [CoAP and MQTT-SN benchmark adapter](https://github.com/qursa-uc3m/libcoap-pqc-bench/blob/e6050995a3a66cfda1e62650013703ba6442a414/benchmark/oqs/kem.c). The standalone version leaves device registration to the application, uses wolfCrypt's RNG and keeps measurement code out of the callback.

## Extending the adapter

For **HQC or FrodoKEM** in DTLS 1.3, use [wolfssl-oqs-groups](https://github.com/qursa-uc3m/wolfssl-oqs-groups). That project provides versioned wolfSSL patches for private-use groups, with its own DTLS loopback tests. It works independently of this callback.

This implementation handles ML-KEM only. [wolfSSL 5.9.4's callback types](https://github.com/wolfSSL/wolfssl/blob/v5.9.4-stable/wolfssl/wolfcrypt/types.h#L1696-L1808) also cover FrodoKEM and signatures such as ML-DSA, Falcon and SLH-DSA. Each needs its own key conversion, operation handling and interoperability tests. A signature adapter must preserve the message and context semantics expected by both libraries. A new TLS group also needs negotiation and wire-format support in both peers.

## License and attribution

Copyright (c) 2025-2026 Javier Blanco-Romero ([@fj-blanco](https://github.com/fj-blanco))<br>
Pervasive Computing Laboratory (PerLab)<br>
Telematic Engineering Department, Universidad Carlos III de Madrid ([@perlab-uc3m](https://github.com/perlab-uc3m))

The [MIT License](LICENSE) covers the original code in this repository. Dependencies retain their own licenses. Review [wolfSSL's GPLv3 and commercial licensing options](https://www.wolfssl.com/license/) and the [liboqs license and component notices](https://github.com/open-quantum-safe/liboqs/blob/0.17.0/LICENSE.txt) before distributing a combined build.
