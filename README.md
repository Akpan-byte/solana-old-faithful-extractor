# solana-old-faithful-extractor

Streaming Rust extractor (`of_extract_rs`) that decodes Solana Old Faithful CARv1 epoch archives directly from HTTP into Compact Lossless v2 Zstd-12 Parquet tables.

## Components

- `src/` — Streaming CARv1 parser, transaction/DEX/funding/pool-create decoders, and Parquet writers (`Cargo.toml`, `Cargo.lock`).
- `stream_of_epoch.sh` — Chunked HTTP/1.1 range streamer (4 GiB chunks with resume/retry) feeding `of_extract_rs` over stdin to avoid HTTP/2 stream resets.
- `.github/workflows/old_faithful_extract.yml` — Parallel GitHub Actions matrix workflow that builds, extracts requested epochs, and uploads Parquet outputs to Google Drive via `rclone`.

## Local Usage

```bash
cargo build --release
mkdir -p out_ep1118
./stream_of_epoch.sh 1118 out_ep1118 \
  | ./target/release/of_extract_rs \
      --epoch 1118 \
      --url - \
      --out-dir out_ep1118 \
      --min-funding-lamports 10000000
```

## GitHub Actions Secrets

- `RCLONE_CONF_B64` — Base64-encoded `rclone.conf` containing the `[gdrive]` remote.
- `RCLONE_GDRIVE_REMOTE_PATH` — Destination folder path inside `gdrive:`.
