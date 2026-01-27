#!/usr/bin/env bash

RULES=$(awk '{ printf "MAP %s 127.0.0.1,", $1 }' hosts.list)
RULES="${RULES%,}"

FORCE_QUIC=$(awk '{ printf "%s:443,", $1 }' hosts.list)
FORCE_QUIC="${FORCE_QUIC%,}"

open -na "Google Chrome" --args \
  --user-data-dir=/tmp/chrome-dev-profile \
  --host-resolver-rules="$RULES" \
  --enable-quic \
  --origin-to-force-quic-on="$FORCE_QUIC" \
  --disable-features=UseDnsHttpsSvcbAlpn

echo "Don't forget to visit chrome://certificate-manager/localcerts/usercerts and install the CA!"
