#!/bin/sh
set -eu
umask 077
dir=$(mktemp -d)
trap 'rm -f "$dir/key.pem" "$dir/cert.pem"; rmdir "$dir"' EXIT
"$1" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
    -out "$dir/cert.pem" -keyout "$dir/key.pem"
"$2" "$dir/cert.pem" "$dir/key.pem"
