#!/usr/bin/env bash
set -euo pipefail

EPOCH="${1:?usage: stream_of_epoch.sh <epoch> <out_dir>}"
OUT_DIR="${2:?usage: stream_of_epoch.sh <epoch> <out_dir>}"
URL="https://files.old-faithful.net/${EPOCH}/epoch-${EPOCH}.car"
SUB_CHUNK=$((256 * 1024 * 1024))
PARALLEL="${OF_PARALLEL:-4}"
BUF_DIR=$(mktemp -d)
trap "rm -rf \"$BUF_DIR\"" EXIT

mkdir -p "$OUT_DIR"

TOTAL=$(curl -fsSIL --http1.1 --retry 5 --retry-delay 5 "$URL" \
  | awk -F": " "tolower(\$1)==\"content-length\"{gsub(/\r/,\"\",\$2); v=\$2} END{print v}")
if ! [[ "$TOTAL" =~ ^[0-9]+$ ]] || [ "$TOTAL" -le 0 ]; then
  echo "[wrapper] ERROR: bad content-length for $URL: \"$TOTAL\"" >&2
  exit 1
fi
echo "[wrapper] epoch=$EPOCH total_bytes=$TOTAL sub_chunk=$SUB_CHUNK parallel=$PARALLEL" >&2

fetch_one() {
  local idx="$1" s="$2" e="$3" expected="$4"
  local dst="${BUF_DIR}/chunk_${idx}.part"
  local tmp="${BUF_DIR}/chunk_${idx}.tmp"
  local attempt=0
  while [ "$attempt" -lt 20 ]; do
    attempt=$((attempt + 1))
    rm -f "$tmp"
    local http_code
    http_code=$(curl -sS --fail --http1.1 \
      --connect-timeout 25 --speed-limit 65536 --speed-time 45 \
      -r "${s}-${e}" -w "%{http_code}" -o "$tmp" "$URL" 2>/dev/null || true)
    local sz=0
    if [ -f "$tmp" ]; then sz=$(wc -c < "$tmp" | tr -d " "); fi
    if [ "$http_code" = "206" ] || [ "$http_code" = "200" ]; then
      if [ "$sz" -eq "$expected" ]; then
        mv "$tmp" "$dst"
        return 0
      fi
    fi
    rm -f "$tmp"
    local wait_s=$(( 5 * attempt ))
    if [ "$wait_s" -gt 60 ]; then wait_s=60; fi
    echo "[wrapper] warn epoch=$EPOCH chunk=$idx range=${s}-${e} http=${http_code:-err} got=${sz}/${expected} attempt=${attempt}/20 backoff=${wait_s}s" >&2
    sleep "$wait_s"
  done
  echo "[wrapper] ERROR epoch=$EPOCH chunk=$idx failed after 20 retries at ${s}-${e}" >&2
  return 1
}

n_chunks=$(( (TOTAL + SUB_CHUNK - 1) / SUB_CHUNK ))
echo "[wrapper] epoch=$EPOCH total_chunks=$n_chunks" >&2

next_fetch=0
declare -A PIDS=()

launch_batch() {
  while [ "${#PIDS[@]}" -lt "$PARALLEL" ] && [ "$next_fetch" -lt "$n_chunks" ]; do
    local idx="$next_fetch"
    local s=$(( idx * SUB_CHUNK ))
    local e=$(( s + SUB_CHUNK - 1 ))
    if [ "$e" -ge "$TOTAL" ]; then e=$(( TOTAL - 1 )); fi
    local exp=$(( e - s + 1 ))
    fetch_one "$idx" "$s" "$e" "$exp" &
    PIDS["$idx"]=$!
    next_fetch=$(( next_fetch + 1 ))
  done
}

launch_batch

for (( i=0; i<n_chunks; i++ )); do
  pid="${PIDS[$i]}"
  if ! wait "$pid"; then
    echo "[wrapper] ERROR: aborting on chunk $i" >&2
    exit 1
  fi
  unset "PIDS[$i]"
  launch_batch
  cat "${BUF_DIR}/chunk_${i}.part"
  rm -f "${BUF_DIR}/chunk_${i}.part"
  if [ $(( (i + 1) % 16 )) -eq 0 ] || [ $(( i + 1 )) -eq "$n_chunks" ]; then
    emitted=$(( (i + 1) * SUB_CHUNK ))
    if [ "$emitted" -gt "$TOTAL" ]; then emitted="$TOTAL"; fi
    echo "[wrapper] chunk_ok epoch=$EPOCH chunk=$((i+1))/${n_chunks} offset=${emitted}/${TOTAL}" >&2
  fi
done
echo "[wrapper] DONE epoch=$EPOCH all ${n_chunks} chunks streamed cleanly" >&2
