#!/usr/bin/env bash
# Test PKI. Runs before the policy is installed, like a CA on another machine.
#   good: CA P-384 (SHA-384) -> server P-521 (allowed by both profiles)
#   weak: RSA-2048 key, SHA-1 signature (the "rogue" servers)
set -euo pipefail
out=${1:-/demo/certs}
mkdir -p "$out" && cd "$out"
export OPENSSL_CONF=/demo/scripts/no-policy.cnf
o() { openssl "$@" 2>/dev/null; }
ext=$'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth'

o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -days 365 -nodes \
  -subj "/CN=Demo Root CA" -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.pem

leaf() { # name keyopts digest
  o req -new -newkey "$2" ${3:+-pkeyopt "$3"} -nodes -subj "/CN=$1" -keyout "$1.key" -out "$1.csr"
  o x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 "-$4" \
    -extfile <(printf '%s\n' "$ext") -out "$1.pem"
  rm -f "$1.csr"
}
leaf server-p521  ec  ec_paramgen_curve:P-521 sha384
leaf rogue-rsa2048 rsa:2048 "" sha256
leaf rogue-sha1   ec  ec_paramgen_curve:P-521 sha1
ls "$out"
