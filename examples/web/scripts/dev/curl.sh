#!/usr/bin/env bash

LOOPBACK=127.0.0.1

ARGS=()
while read -r host; do
  [ -z "$host" ] && continue
  ARGS+=(--resolve "$host:443:$LOOPBACK")
done < hosts.list

curl --http3-only "${ARGS[@]}" "$@"
