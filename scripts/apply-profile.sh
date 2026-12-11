#!/usr/bin/env bash
# Sign a profile with the demo key (its public half is compiled into this image's provider)
# and install it system-wide.
set -euo pipefail
profile=$1
lexcipherctl build "/demo/profiles/$profile.yaml" --out "/tmp/$profile.bin" \
  --sign-key /etc/lexcipher/demo-signing.pem
lexcipherctl apply "/demo/profiles/$profile.yaml" --policy "/tmp/$profile.bin"
lexcipherctl status
