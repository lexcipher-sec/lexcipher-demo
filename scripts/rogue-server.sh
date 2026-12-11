#!/usr/bin/env bash
# A weak server on "another machine" (no lexcipher policy). Our clients must refuse it.
#   rogue-server.sh <port> <name>    names: rsa2048 sha1-cert cbc-only tls1.1-only
set -euo pipefail
port=$1 name=$2 c=/demo/certs
case $name in
  rsa2048)     args=(-cert $c/rogue-rsa2048.pem -key $c/rogue-rsa2048.key) ;;
  sha1-cert)   args=(-cert $c/rogue-sha1.pem -key $c/rogue-sha1.key -cipher 'DEFAULT@SECLEVEL=0') ;;
  cbc-only)    args=(-cert $c/server-p521.pem -key $c/server-p521.key -no_tls1_3
                     -cipher 'ECDHE-ECDSA-AES256-SHA384:ECDHE-ECDSA-AES256-SHA') ;;
  tls1.1-only) args=(-cert $c/server-p521.pem -key $c/server-p521.key -tls1_1
                     -cipher 'DEFAULT@SECLEVEL=0') ;;
  *) echo "unknown rogue server $name" >&2; exit 2 ;;
esac
exec env OPENSSL_CONF=/demo/scripts/no-policy.cnf openssl s_server -accept "$port" -www -quiet "${args[@]}"
