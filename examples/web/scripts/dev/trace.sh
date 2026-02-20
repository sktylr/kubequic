#!/usr/bin/env bash

set -euo pipefail

usage() {
  echo "Usage: $0 -n <count> -o <output_dir> -u <url> [-s <sleep>] [-- <extra curl args>]"
  exit 1
}

COUNT=""
OUTDIR=""
URL=""
SLEEP="1"
EXTRA_CURL_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    -n)
      COUNT="$2"
      shift 2
      ;;
    -o)
      OUTDIR="$2"
      shift 2
      ;;
    -u)
      URL="$2"
      shift 2
      ;;
    -s)
      SLEEP="$2"
      shift 2
      ;;
    --)
      shift
      EXTRA_CURL_ARGS=("$@")
      break
      ;;
    *)
      usage
      ;;
  esac
done

[[ -z "${COUNT}" || -z "${OUTDIR}" || -z "${URL}" ]] && usage

mkdir -p "${OUTDIR}"

CURL_CMD=(./curl.sh -s -o /dev/null -D - -w '\n---META---\n%{json}\n' "$URL")
if [ "${#EXTRA_CURL_ARGS[@]}" -gt 0 ]; then
  CURL_CMD+=("${EXTRA_CURL_ARGS[@]}")
fi

for ((i=0; i<COUNT; i++)); do
  printf -v FILE "%02d.curl" "$i"

  echo "[$i] Executing request, saving to $FILE..."
  "${CURL_CMD[@]}" | jq -R -s '
    split("---META---") as $parts |
    {
      headers_raw: $parts[0],
      meta: ($parts[1] | fromjson)
    }
  ' > "${OUTDIR}/${FILE}"

  sleep $SLEEP

done
