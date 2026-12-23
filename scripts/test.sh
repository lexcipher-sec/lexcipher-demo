#!/usr/bin/env bash
# Every scenario against the installed profile; compares with the expected result.
#   test.sh <ncs-moderate|ncs-advanced>        exit 0 = all as expected
set -uo pipefail
profile=$1 d=/demo c=/demo/certs
G=$'\e[32m' R=$'\e[31m' Y=$'\e[33m' B=$'\e[1m' N=$'\e[0m'

python3 $d/python/server.py $c/server-p521.pem $c/server-p521.key 8443 >/tmp/py.log 2>&1 &
[ "$profile" = ncs-moderate ] && node $d/node/server.js $c/server-p521.pem $c/server-p521.key 8444 >/tmp/node.log 2>&1 &
trap 'kill $(jobs -p) 2>/dev/null' EXIT
wait_port() { for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; }
wait_port 8443; [ "$profile" = ncs-moderate ] && wait_port 8444

# Python clients. On ADVANCED both are refused (see README): the ssl module hashes every
# certificate key with SHA-256, and pyOpenSSL's cryptography activates `default`, which
# lexcipher-openssl >= 0.4.0 no longer lets serve the denied SHA-256. Node: MODERATE only.
pyc="python3 $d/python/client.py"; ports="8443 8444"
# ADVANCED has no Python client under the policy: the rogue-server checks use openssl s_client
# (positive control below), so a refusal there means the rogue server, not the client.
if [ "$profile" = ncs-advanced ]; then ports=8443; fi
sc() { echo "openssl s_client -brief -verify_return_error -CAfile $c/ca.pem -connect localhost:$1 </dev/null"; }

# what | command | expected on moderate | expected on advanced
rows=(
  "openssl s_client -> python server|$(sc 8443)|ok|ok"
  "python pyOpenSSL -> python server|python3 $d/python/client_pyopenssl.py localhost 8443 $c/ca.pem|ok|refused"
  "python ssl module -> python server|python3 $d/python/client.py localhost 8443 $c/ca.pem|ok|refused"
)
[ "$profile" = ncs-moderate ] && rows+=(
  "node   -> node server  |node $d/node/client.js localhost 8444 $c/ca.pem|ok|-"
  "python -> node server  |$pyc localhost 8444 $c/ca.pem|ok|-"
  "node   -> python server|node $d/node/client.js localhost 8443 $c/ca.pem|ok|-"
)
for a in tls1.0 tls1.1 cbc aes128-gcm tls13-aes128 chacha20 sha1-sigs p256; do
  case $a in aes128-gcm|tls13-aes128|p256) m=ok ;; *) m=refused ;; esac
  for port in $ports; do
    srv=python; [ $port = 8444 ] && srv=node
    what=attack; [ $m = ok ] && what=probe   # allowed on MODERATE, not weak
    rows+=("$what $a -> $srv server|$d/scripts/attack.sh $port $a|$m|refused")
  done
done

pass=0 fail=0
printf "${B}%-40s %-9s %-9s %s${N}\n" "scenario ($profile)" expected got result
check() { # what cmd expected
  local got
  if bash -c "$2" >/tmp/out.txt 2>&1; then got=ok; else got=refused; fi
  if [ "$got" = "$3" ]; then r="${G}PASS${N}"; pass=$((pass+1)); else r="${R}FAIL${N}"; fail=$((fail+1)); fi
  printf "%-40s %-9s %-9s %s\n" "$1" "$3" "$got" "$r"
  [ "$got" = "$3" ] || grep -v '^lexcipher-audit' /tmp/out.txt | head -3 | sed 's/^/      /'
}
for row in "${rows[@]}"; do
  IFS='|' read -r what cmd m a <<<"$row"
  exp=$m; [ "$profile" = ncs-advanced ] && exp=$a
  check "$what" "$cmd" "$exp"
done

for rogue in rsa2048 sha1-cert cbc-only tls1.1-only; do
  $d/scripts/rogue-server.sh 9443 $rogue >/dev/null 2>&1 &
  rpid=$!; wait_port 9443
  m=refused; [ $rogue = rsa2048 ] && m=ok   # moderate: RSA verify is audit, not enforce
  exp=$m; [ "$profile" = ncs-advanced ] && exp=refused
  if [ "$profile" = ncs-advanced ]; then rc="$(sc 9443)"; else rc="$pyc localhost 9443 $c/ca.pem"; fi
  check "client -> rogue $rogue" "$rc" "$exp"
  [ "$profile" = ncs-moderate ] && check "node   -> rogue $rogue" "node $d/node/client.js localhost 9443 $c/ca.pem" "$exp"
  kill $rpid 2>/dev/null; wait $rpid 2>/dev/null
done

echo
printf "${B}%d passed, %d failed${N}\n" $pass $fail
[ $fail = 0 ]
