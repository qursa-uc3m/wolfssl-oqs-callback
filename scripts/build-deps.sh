#!/bin/sh
# Build the tested revisions in a local prefix. No system installation.
set -eu
cd "$(dirname "$0")/.."
prefix="$PWD/.deps/local"
jobs=${JOBS:-4}
mkdir -p .deps
cd .deps

checkout() {
    if [ ! -e "$1" ]; then
        git clone --depth 1 --branch "$3" "https://github.com/$2.git" "$1"
    fi
    if [ "$(git -C "$1" rev-parse HEAD)" != "$4" ]; then
        echo "Unexpected revision in .deps/$1. Use a clean checkout." >&2
        exit 1
    fi
}

checkout wolfssl wolfSSL/wolfssl v5.9.4-stable 3c5eead44904df64e6a5a1f4ebdce377d35a849a
checkout liboqs open-quantum-safe/liboqs 0.17.0 53cad902c0e2b9104de2497c0cf2c86d1f6a2b83
(
    cd wolfssl
    ./autogen.sh
    ./configure --prefix="$prefix" --libdir="$prefix/lib" \
        --enable-cryptocb --enable-mlkem --enable-tls-mlkem-standalone \
        --disable-examples --disable-crypttests
    make -j"$jobs"
    make install
)
cmake -S liboqs -B liboqs/build -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib \
    -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF \
    -DOQS_MINIMAL_BUILD='KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024'
cmake --build liboqs/build --parallel "$jobs"
cmake --install liboqs/build
