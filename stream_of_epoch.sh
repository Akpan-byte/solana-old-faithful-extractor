#!/usr/bin/env bash
set -euo pipefail

EPOCH="${1:?usage: stream_of_epoch.sh <epoch> <out_dir>}"
OUT_DIR="${2:?usage: stream_of_epoch.sh <epoch> <out_dir>}"
URL="https://files.old-faithful.net/${EPOCH}/epoch-${EPOCH}.car"
CHUNK=$((4 * 1024 * 1024 * 1024)) # 4 GiB HTTP/1.1 range chunks (avoids HTTP/2 stream resets)

mkdir -p "$OUT_DIR"

TOTAL=$(curl -sSIL --http1.1 --retry 5 --retry-delay 2 "$URL" \
  | awk -F': ' 'tolower($1)=="content-length"{gsub(/\r/,"",$2); v=$2} END{print v}')
if ! [[ "$TOTAL" =~ ^[0-9]+$ ]] || [ "$TOTAL" -le 0 ]; then
  echo "[wrapper] ERROR: bad content-length for $URL: '$TOTAL'" >&2
  exit 1
fi
echo "[wrapper] epoch=$EPOCH total_bytes=$TOTAL chunk=$CHUNK" >&2

offset=0
while [ "$offset" -lt "$TOTAL" ]; do
  end=$((offset + CHUNK - 1))
  if [ "$end" -ge "$TOTAL" ]; then end=$((TOTAL - 1)); fi
  expected=$((end - offset + 1))
  attempt=0
  got=0
  while [ "$got" -lt "$expected" ]; do
    attempt=$((attempt + 1))
    s=$((offset + got))
    if [ "$attempt" -gt 12 ]; then
      echo "[wrapper] ERROR: too many retries at byte $s/$TOTAL" >&2
      exit 1
    fi
    tmp_cnt=$(mktemp)
    tmp_err=$(mktemp)
    pipe_rc=0
    curl -sS --http1.1 --connect-timeout 20 --speed-limit 65536 --speed-time 30 \
         -r "${s}-${end}" "$URL" 2>"$tmp_err" \
         | tee >(wc -c > "$tmp_cnt") || pipe_rc=$?
    if [ "$pipe_rc" -ne 0 ]; then
      echo "[wrapper] warn: curl rc=$pipe_rc at $s-$end (attempt $attempt), retrying in 2s..." >&2
      cat "$tmp_err" >&2 || true
      sleep 2
    fi
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      [ -s "$tmp_cnt" ] && break
      sleep 0.1
    done
    chunk_bytes=$(tr -cd '0-9' < "$tmp_cnt" 2>/dev/null || true)
    chunk_bytes="${chunk_bytes:-0}"
    rm -f "$tmp_cnt" "$tmp_err"
    got=$((got + chunk_bytes))
    echo "[wrapper] progress epoch=$EPOCH range=${s}-${end} chunk_got=${got}/${expected} attempt=${attempt}" >&2
  done
  offset=$((end + 1))
  echo "[wrapper] chunk_ok epoch=$EPOCH offset=${offset}/${TOTAL}" >&2
done
