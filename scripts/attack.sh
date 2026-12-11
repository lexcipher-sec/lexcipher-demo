#!/usr/bin/env bash
# A client from "another machine" (no lexcipher policy) that tries a weak handshake.
#   attack.sh <port> <name>     names: tls1.0 tls1.1 cbc aes128-gcm tls13-aes128 chacha20 sha1-sigs p256
set -uo pipefail
port=$1 name=$2
case $name in
  tls1.0)       args=(-tls1   -cipher 'DEFAULT@SECLEVEL=0') ;;
  tls1.1)       args=(-tls1_1 -cipher 'DEFAULT@SECLEVEL=0') ;;
  cbc)          args=(-tls1_2 -cipher 'ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES256-SHA384@SECLEVEL=0') ;;
  aes128-gcm)   args=(-tls1_2 -cipher 'ECDHE-ECDSA-AES128-GCM-SHA256') ;;
  tls13-aes128) args=(-tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256) ;;
  chacha20)     args=(-tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256) ;;
  sha1-sigs)    args=(-tls1_2 -sigalgs 'ECDSA+SHA1' -cipher 'DEFAULT@SECLEVEL=0') ;;
  p256)         args=(-tls1_3 -groups P-256) ;;
  *) echo "unknown attack $name" >&2; exit 2 ;;
esac
out=$(OPENSSL_CONF=/demo/scripts/no-policy.cnf timeout 5 openssl s_client -connect "localhost:$port" \
        -servername localhost -brief "${args[@]}" </dev/null 2>&1)
if grep -q 'CONNECTION ESTABLISHED' <<<"$out"; then
  echo "ACCEPTED $(grep -E 'Protocol version|Ciphersuite' <<<"$out" | awk -F': ' '{printf "%s ", $2}')"
  exit 0
fi
echo "REFUSED  $(grep -m1 -oE 'alert [a-z ]+|no protocols available|no cipher[a-z ]*|wrong version number|handshake failure|unsupported protocol' <<<"$out" | head -1 || echo 'handshake failed')"
exit 1
