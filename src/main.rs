mod decoders;
mod writers;

use clap::Parser;
use decoders::{
    b58_to_32, collect_pool_hint, compute_router_flags, contains_subslice, decode_cbor,
    decode_meteora_swap, decode_pool_create, decode_spl_lp_event, decode_spl_transfer, decode_system_funding, ix_kind_id,
    SplTransferRow, TOKEN_2022_PROGRAM_BYTES, TOKEN_PROGRAM_BYTES,
    jito_tip_lamports, meteora_event_key, orientation_id, parse_logs_for_swaps, parse_meta_proto,
    parse_tx_wire, quick_scan_dex_mask, read_varint_buf, read_varint_stream, slice_to_32, b58,
    Dex, MeteoraEventKey, PoolHint, SwapCtx, SwapRow, ANCHOR_EVENT_IX_TAG, DISC_METEORA_SWAP,
    SYSTEM_PROGRAM,
};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufReader, Read};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use writers::{
    AddrInterner, FundingOutRow, FundingWriter, PoolCreateOutRow, PoolCreatesWriter, LpEventOutRow,
    LpEventWriter,
    SplTransferOutRow,
    SplTransferWriter, SwapOutRow,
    SwapsRawWriter, SwapsWriter, TxOutRow, TxsSigWriter, TxsWriter,
};

const MAX_CAR_HEADER_LEN: u64 = 1024 * 1024; // 1 MiB
const MAX_CAR_BLOCK_LEN: u64 = 64 * 1024 * 1024; // 64 MiB
const MAX_META_DECOMPRESSED_LEN: u64 = 64 * 1024 * 1024; // 64 MiB

#[derive(Parser, Debug)]
#[command(
    name = "of_extract_rs",
    about = "Streaming Old Faithful Solana CARv1 extractor (Compact Lossless v2)"
)]
struct Args {
    /// Epoch number (e.g. 1118)
    #[arg(long)]
    epoch: u64,

    /// CAR archive URL (default: https://files.old-faithful.net/<N>/epoch-<N>.car), or "-" for stdin
    #[arg(long)]
    url: Option<String>,

    /// Output directory for Parquet files
    #[arg(long, default_value = ".")]
    out_dir: PathBuf,

    /// Optional byte cap for smoke tests
    #[arg(long)]
    max_bytes: Option<u64>,

    /// Minimum native SOL transfer in lamports for funding edges (default: 0.01 SOL)
    #[arg(long, default_value_t = 10_000_000)]
    min_funding_lamports: u64,

    /// Minimum raw units for USDC/USDT SPL transfers (default: 1_000_000 = $1.00)
    #[arg(long, default_value_t = 1_000_000)]
    min_stable_raw: u64,

    /// Emit all non-self SPL transfers across all mints even in non-swap/non-funding txs
    #[arg(long, default_value_t = false)]
    track_all_spl: bool,
}

enum InputSource {
    Stdin(BufReader<io::StdinLock<'static>>),
    Curl {
        child: Child,
        reader: BufReader<std::process::ChildStdout>,
    },
}

impl InputSource {
    fn as_read(&mut self) -> &mut dyn Read {
        match self {
            InputSource::Stdin(r) => r,
            InputSource::Curl { reader, .. } => reader,
        }
    }
    fn finish(self, reached_max_bytes: bool) -> io::Result<()> {
        if let InputSource::Curl { mut child, reader } = self {
            drop(reader);
            if reached_max_bytes {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(());
            }
            let status = child.wait()?;
            if !status.success() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("curl exited with status {status}"),
                ));
            }
        }
        Ok(())
    }
}

fn open_input(url: &str) -> io::Result<InputSource> {
    if url == "-" {
        let stdin = Box::leak(Box::new(io::stdin()));
        return Ok(InputSource::Stdin(BufReader::with_capacity(
            4 * 1024 * 1024,
            stdin.lock(),
        )));
    }
    let mut child = Command::new("curl")
        .args(["-fsSL", "--retry", "3", "--retry-delay", "2", url])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "failed to capture curl stdout"))?;
    Ok(InputSource::Curl {
        child,
        reader: BufReader::with_capacity(4 * 1024 * 1024, stdout),
    })
}

#[inline]
fn emit_swap(
    row: SwapRow,
    tx_id: u32,
    addrs: &mut AddrInterner,
    swaps_w: &mut SwapsWriter,
    swaps_raw_w: &mut SwapsRawWriter,
) -> io::Result<()> {
    let pool_id = addrs.intern(b58_to_32(&row.pool_id).unwrap_or([0u8; 32]))?;
    let in_mint_id = addrs.intern(b58_to_32(&row.input_mint).unwrap_or([0u8; 32]))?;
    let out_mint_id = addrs.intern(b58_to_32(&row.output_mint).unwrap_or([0u8; 32]))?;
    let swap_idx = row.swap_idx;
    let raw_event = row.raw_event;
    swaps_w.push(SwapOutRow {
        slot: row.slot,
        tx_idx: row.tx_idx,
        tx_id,
        swap_idx,
        dex: row.dex_id,
        dex_name: row.dex,
        pool_id,
        in_mint_id,
        out_mint_id,
        orientation: orientation_id(row.orientation),
        is_buy: row.is_buy,
        is_cpi: row.is_cpi,
        is_t22: row.is_t22,
        vsol_drained: row.vsol_drained,
        has_tf_hint: row.has_transfer_fee_hint,
        token_decimals: row.token_decimals,
        amount_in: row.amount_in,
        amount_out: row.amount_out,
        fee_in: row.fee_in,
        fee_out: row.fee_out,
        vsol: row.vsol,
        vtok: row.vtok,
        px: row.px,
    })?;
    swaps_raw_w.push(tx_id, swap_idx, raw_event)?;
    Ok(())
}

fn main() -> io::Result<()> {
    let args = Args::parse();
    fs::create_dir_all(&args.out_dir)?;
    let url = args.url.unwrap_or_else(|| {
        format!(
            "https://files.old-faithful.net/{}/epoch-{}.car",
            args.epoch, args.epoch
        )
    });

    let addrs_path = args.out_dir.join(format!("addrs_ep{}.parquet", args.epoch));
    let txs_path = args.out_dir.join(format!("txs_ep{}.parquet", args.epoch));
    let txs_sig_path = args.out_dir.join(format!("txs_sig_ep{}.parquet", args.epoch));
    let swaps_path = args.out_dir.join(format!("swaps_ep{}.parquet", args.epoch));
    let swaps_raw_path = args
        .out_dir
        .join(format!("swaps_raw_ep{}.parquet", args.epoch));
    let funding_path = args.out_dir.join(format!("funding_ep{}.parquet", args.epoch));
    let spl_path = args.out_dir.join(format!("spl_transfers_ep{}.parquet", args.epoch));
    let lp_path = args.out_dir.join(format!("lp_events_ep{}.parquet", args.epoch));
    let creates_path = args
        .out_dir
        .join(format!("pool_creates_ep{}.parquet", args.epoch));

    let mut addrs = AddrInterner::new(&addrs_path)?;
    let mut txs_w = TxsWriter::new(&txs_path)?;
    let mut txs_sig_w = TxsSigWriter::new(&txs_sig_path)?;
    let mut swaps_w = SwapsWriter::new(&swaps_path)?;
    let mut swaps_raw_w = SwapsRawWriter::new(&swaps_raw_path)?;
    let mut funding_w = FundingWriter::new(&funding_path)?;
    let mut spl_w = SplTransferWriter::new(&spl_path)?;
    let mut lp_w = LpEventWriter::new(&lp_path)?;
    let mut lp_count: u64 = 0;
    let mut creates_w = PoolCreatesWriter::new(&creates_path)?;

    let mut input = open_input(&url)?;
    let r = input.as_read();

    let t0 = Instant::now();
    let mut last_log = Instant::now();
    let mut bytes_read: u64 = 0;

    // CARv1 header
    let (hlen, nr) = read_varint_stream(r)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "empty CAR stream"))?;
    if hlen > MAX_CAR_HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("CAR header exceeds limit: {hlen} > {MAX_CAR_HEADER_LEN}"),
        ));
    }
    bytes_read += nr;
    let mut hdr = vec![0u8; hlen as usize];
    r.read_exact(&mut hdr)?;
    bytes_read += hlen;

    let mut blk_buf = Vec::with_capacity(256 * 1024);
    let mut meta_buf = Vec::with_capacity(64 * 1024);
    let mut slots_seen: HashSet<u64> = HashSet::new();
    let mut slot_ts: HashMap<u64, i64> = HashMap::new();
    let mut dup_slots: u64 = 0;
    let mut total_tx: u64 = 0;
    let mut v1_tx: u64 = 0;
    let mut next_tx_id: u32 = 0;
    let mut parse_err: u64 = 0;
    let mut meta_zstd_fail: u64 = 0;
    let mut meta_empty: u64 = 0;
    let mut swap_count: u64 = 0;
    let mut funding_count: u64 = 0;
    let mut spl_count: u64 = 0;
    let mut create_count: u64 = 0;
    let mut swaps_tmp = Vec::with_capacity(16);
    let mut ray_v4_pools = Vec::with_capacity(4);
    let mut pool_hints: Vec<PoolHint> = Vec::with_capacity(8);
    let mut meteora_cpi_counts: HashMap<MeteoraEventKey, usize> = HashMap::new();

    let max_bytes = args.max_bytes.unwrap_or(u64::MAX);
    let mut reached_max_bytes = false;

    loop {
        if bytes_read >= max_bytes {
            reached_max_bytes = args.max_bytes.is_some();
            break;
        }
        let Some((blen, nr)) = read_varint_stream(r)? else {
            break;
        };
        if blen > MAX_CAR_BLOCK_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("CAR block exceeds limit: {blen} > {MAX_CAR_BLOCK_LEN}"),
            ));
        }
        bytes_read = bytes_read.saturating_add(nr);
        let blen_u = blen as usize;
        if blen_u > blk_buf.capacity() {
            blk_buf.reserve(blen_u - blk_buf.capacity());
        }
        blk_buf.resize(blen_u, 0);
        r.read_exact(&mut blk_buf)?;
        bytes_read = bytes_read.saturating_add(blen);

        let mut p = 0usize;
        let Some(_ver) = read_varint_buf(&blk_buf, &mut p) else {
            continue;
        };
        let Some(codec) = read_varint_buf(&blk_buf, &mut p) else {
            continue;
        };
        let Some(_mh_code) = read_varint_buf(&blk_buf, &mut p) else {
            continue;
        };
        let Some(mh_len) = read_varint_buf(&blk_buf, &mut p) else {
            continue;
        };
        if codec != 0x71 {
            continue;
        }
        let Ok(mh_len_u) = usize::try_from(mh_len) else {
            continue;
        };
        let Some(payload_start) = p.checked_add(mh_len_u) else {
            continue;
        };
        if payload_start >= blk_buf.len() {
            continue;
        }
        let mut cpos = 0usize;
        let Some(obj) = decode_cbor(&blk_buf[payload_start..], &mut cpos) else {
            continue;
        };
        let Some(arr) = obj.as_array() else {
            continue;
        };
        if arr.is_empty() {
            continue;
        }
        let Some(kind) = arr[0].as_u64() else {
            continue;
        };

        if kind == 2 && arr.len() >= 5 {
            if let Some(slot) = arr[1].as_u64() {
                if !slots_seen.insert(slot) {
                    dup_slots += 1;
                    continue;
                }
                if let Some(meta_arr) = arr[4].as_array() {
                    if meta_arr.len() >= 2 {
                        if let Some(bt) = meta_arr[1].as_i64() {
                            slot_ts.insert(slot, bt);
                        }
                    }
                }
            }
        } else if kind == 0 && arr.len() >= 5 {
            total_tx += 1;
            let Some(df_data) = arr[1].as_array() else {
                continue;
            };
            let Some(df_meta) = arr[2].as_array() else {
                continue;
            };
            let Some(slot) = arr[3].as_u64() else {
                continue;
            };
            let tx_idx = arr[4].as_u64().unwrap_or(0) as u32;
            let (Some(raw_tx), Some(raw_meta_z)) = (
                df_data.get(4).and_then(|v| v.as_bytes()),
                df_meta.get(4).and_then(|v| v.as_bytes()),
            ) else {
                meta_empty += 1;
                continue;
            };
            if raw_meta_z.is_empty() {
                meta_empty += 1;
                continue;
            }

            let raw_meta: &[u8] = if raw_meta_z.len() >= 4
                && raw_meta_z[0] == 0x28
                && raw_meta_z[1] == 0xb5
                && raw_meta_z[2] == 0x2f
                && raw_meta_z[3] == 0xfd
            {
                meta_buf.clear();
                let mut dec = match zstd::stream::Decoder::new(raw_meta_z) {
                    Ok(d) => d,
                    Err(_) => {
                        meta_zstd_fail += 1;
                        continue;
                    }
                };
                match dec
                    .by_ref()
                    .take(MAX_META_DECOMPRESSED_LEN + 1)
                    .read_to_end(&mut meta_buf)
                {
                    Ok(_) if (meta_buf.len() as u64) <= MAX_META_DECOMPRESSED_LEN => &meta_buf,
                    _ => {
                        meta_zstd_fail += 1;
                        continue;
                    }
                }
            } else {
                raw_meta_z
            };

            let dex_mask = quick_scan_dex_mask(raw_tx) | quick_scan_dex_mask(raw_meta);
            let maybe_sys = contains_subslice(raw_tx, &SYSTEM_PROGRAM)
                || contains_subslice(raw_meta, &SYSTEM_PROGRAM);
            if dex_mask == 0 && !maybe_sys {
                continue;
            }

            let Some(tx) = parse_tx_wire(raw_tx) else {
                parse_err += 1;
                continue;
            };
            if tx.tx_ver == 2 {
                v1_tx += 1;
            }
            let Some(meta) = parse_meta_proto(raw_meta) else {
                parse_err += 1;
                continue;
            };
            let tx_ok = !meta.failed;

            let mut all_keys: Vec<&[u8]> =
                Vec::with_capacity(tx.keys.len() + meta.loaded_w.len() + meta.loaded_r.len());
            all_keys.extend_from_slice(&tx.keys);
            all_keys.extend_from_slice(&meta.loaded_w);
            all_keys.extend_from_slice(&meta.loaded_r);

            let signer_pk = tx
                .keys
                .first()
                .and_then(|k| slice_to_32(k))
                .unwrap_or([0u8; 32]);

            // Pass 1: Collect ray_v4_pools, pool_hints, and sum jito_tip in strict execution order.
            ray_v4_pools.clear();
            pool_hints.clear();
            meteora_cpi_counts.clear();
            let mut tx_swap_idx: u16 = 0;
            let mut tx_ix_seq: u16 = 0;
            let mut jito_tip: u64 = 0;
            let mut cur_tx_id: Option<u32> = None;
            let mut tx_block_ts_override: Option<i64> = None;

            for (i, ix) in tx.ixs.iter().enumerate() {
                if ix.pid_idx < all_keys.len() {
                    let pid = all_keys[ix.pid_idx];
                    if pid == SYSTEM_PROGRAM {
                        if tx_ok {
                            jito_tip = jito_tip.saturating_add(jito_tip_lamports(
                                ix.accs,
                                ix.data,
                                &all_keys,
                            ));
                        }
                    } else if let Some(dex) = Dex::from_bytes(pid) {
                        if let Some(h) = collect_pool_hint(dex, ix.accs, ix.data, &all_keys) {
                            pool_hints.push(h);
                        }
                        if dex == Dex::RaydiumV4
                            && ix.data.len() >= 17
                            && ((ix.accs.len() >= 17 && (ix.data[0] == 9 || ix.data[0] == 11))
                                || (ix.accs.len() >= 8 && (ix.data[0] == 16 || ix.data[0] == 17)))
                        {
                            if let Some(pk) = all_keys.get(ix.accs[1] as usize) {
                                ray_v4_pools.push(b58(pk));
                            }
                        }
                    }
                }
                for grp in meta.inner_groups.iter().filter(|g| g.index == i) {
                    for in_ix in &grp.ixs {
                        if in_ix.pid_idx < all_keys.len() {
                            let pid = all_keys[in_ix.pid_idx];
                            if pid == SYSTEM_PROGRAM {
                                if tx_ok {
                                    jito_tip = jito_tip.saturating_add(jito_tip_lamports(
                                        in_ix.accs,
                                        in_ix.data,
                                        &all_keys,
                                    ));
                                }
                            } else if let Some(dex) = Dex::from_bytes(pid) {
                                if let Some(h) =
                                    collect_pool_hint(dex, in_ix.accs, in_ix.data, &all_keys)
                                {
                                    pool_hints.push(h);
                                }
                                if dex == Dex::RaydiumV4
                                    && in_ix.data.len() >= 17
                                    && ((in_ix.accs.len() >= 17
                                        && (in_ix.data[0] == 9 || in_ix.data[0] == 11))
                                        || (in_ix.accs.len() >= 8
                                            && (in_ix.data[0] == 16 || in_ix.data[0] == 17)))
                                {
                                    if let Some(pk) = all_keys.get(in_ix.accs[1] as usize) {
                                        ray_v4_pools.push(b58(pk));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for grp in meta.inner_groups.iter().filter(|g| g.index >= tx.ixs.len()) {
                for in_ix in &grp.ixs {
                    if in_ix.pid_idx < all_keys.len() {
                        let pid = all_keys[in_ix.pid_idx];
                        if pid == SYSTEM_PROGRAM {
                            if tx_ok {
                                jito_tip = jito_tip.saturating_add(jito_tip_lamports(
                                    in_ix.accs,
                                    in_ix.data,
                                    &all_keys,
                                ));
                            }
                        } else if let Some(dex) = Dex::from_bytes(pid) {
                            if let Some(h) =
                                collect_pool_hint(dex, in_ix.accs, in_ix.data, &all_keys)
                            {
                                pool_hints.push(h);
                            }
                            if dex == Dex::RaydiumV4
                                && in_ix.data.len() >= 17
                                && ((in_ix.accs.len() >= 17
                                    && (in_ix.data[0] == 9 || in_ix.data[0] == 11))
                                    || (in_ix.accs.len() >= 8
                                        && (in_ix.data[0] == 16 || in_ix.data[0] == 17)))
                            {
                                if let Some(pk) = all_keys.get(in_ix.accs[1] as usize) {
                                    ray_v4_pools.push(b58(pk));
                                }
                            }
                        }
                    }
                }
            }

            let ensure_tx_id = |cur: &mut Option<u32>, next: &mut u32| -> io::Result<u32> {
                if let Some(id) = *cur {
                    return Ok(id);
                }
                let id = *next;
                *next = next.checked_add(1).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "tx_id overflow (>u32::MAX)")
                })?;
                *cur = Some(id);
                Ok(id)
            };

            let swap_ctx = SwapCtx {
                slot,
                tx_idx,
                pre_bals: &meta.pre_token_bals,
                post_bals: &meta.post_token_bals,
                pool_hints: &pool_hints,
                used_hints: RefCell::new(vec![false; pool_hints.len()]),
            };

            let mut pending_spl: Vec<SplTransferRow> = Vec::new();
            // Pass 2: Emit funding, SPL transfers, pool creates, and Meteora DLMM emit_cpi! in execution order.
            for (i, ix) in tx.ixs.iter().enumerate() {
                if ix.pid_idx < all_keys.len() {
                    let pid = all_keys[ix.pid_idx];
                    if pid == SYSTEM_PROGRAM {
                        if let Some(f) = decode_system_funding(
                            ix.accs,
                            ix.data,
                            &all_keys,
                            args.min_funding_lamports,
                            false,
                        ) {
                            let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                            let from_id = addrs.intern(f.from_pk)?;
                            let to_id = addrs.intern(f.to_pk)?;
                            funding_w.push(FundingOutRow {
                                tx_id,
                                ix_seq: tx_ix_seq,
                                from_id,
                                to_id,
                                lamports: f.lamports,
                                ix_kind: ix_kind_id(f.ix_kind),
                                is_cpi: f.is_cpi,
                            })?;
                            tx_ix_seq = tx_ix_seq.saturating_add(1);
                            funding_count += 1;
                        }
                    } else if pid == TOKEN_PROGRAM_BYTES || pid == TOKEN_2022_PROGRAM_BYTES {
                        if let Some(mut st) = decode_spl_transfer(
                            pid == TOKEN_2022_PROGRAM_BYTES,
                            ix.accs,
                            ix.data,
                            &all_keys,
                            &meta.pre_token_bals,
                            &meta.post_token_bals,
                            args.min_stable_raw,
                            args.min_funding_lamports,
                            false,
                        ) {
                            st.ix_seq = tx_ix_seq;
                            tx_ix_seq = tx_ix_seq.saturating_add(1);
                            if st.is_major || args.track_all_spl {
                                let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                                let mint_id = addrs.intern(st.mint_pk)?;
                                let from_id = addrs.intern(st.from_pk)?;
                                let to_id = addrs.intern(st.to_pk)?;
                                spl_w.push(SplTransferOutRow {
                                    tx_id,
                                    ix_seq: st.ix_seq,
                                    mint_id,
                                    from_id,
                                    to_id,
                                    amount: st.amount,
                                    decimals: st.decimals,
                                    ix_kind: st.ix_kind,
                                    is_cpi: st.is_cpi,
                                })?;
                                spl_count += 1;
                            } else {
                                pending_spl.push(st);
                            }
                        } else if let Some(lp) = decode_spl_lp_event(
                            pid == TOKEN_2022_PROGRAM_BYTES,
                            ix.accs,
                            ix.data,
                            &all_keys,
                            &meta.pre_token_bals,
                            &meta.post_token_bals,
                            false,
                        ) {
                            let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                            let mint_id = addrs.intern(lp.mint_pk)?;
                            let owner_id = addrs.intern(lp.owner_pk)?;
                            lp_w.push(LpEventOutRow {
                                tx_id,
                                ix_seq: tx_ix_seq,
                                mint_id,
                                owner_id,
                                amount: lp.amount,
                                decimals: lp.decimals,
                                ix_kind: lp.ix_kind,
                                is_burn: lp.is_burn,
                                is_cpi: lp.is_cpi,
                            })?;
                            tx_ix_seq = tx_ix_seq.saturating_add(1);
                            lp_count += 1;
                        }
                    } else if let Some(dex) = Dex::from_bytes(pid) {
                        if let Some(pc) =
                            decode_pool_create(dex, ix.accs, ix.data, &all_keys, signer_pk, false)
                        {
                            let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                            let pool_id = addrs.intern(pc.pool_pk)?;
                            let dev_id = addrs.intern(pc.dev_pk)?;
                            creates_w.push(PoolCreateOutRow {
                                tx_id,
                                dex: pc.dex_id,
                                pool_id,
                                dev_id,
                                is_cpi: pc.is_cpi,
                            })?;
                            create_count += 1;
                        }
                    }
                }
                for grp in meta.inner_groups.iter().filter(|g| g.index == i) {
                    for in_ix in &grp.ixs {
                        if in_ix.pid_idx >= all_keys.len() {
                            continue;
                        }
                        let pid = all_keys[in_ix.pid_idx];
                        if pid == SYSTEM_PROGRAM {
                            if let Some(f) = decode_system_funding(
                                in_ix.accs,
                                in_ix.data,
                                &all_keys,
                                args.min_funding_lamports,
                                true,
                            ) {
                                let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                                let from_id = addrs.intern(f.from_pk)?;
                                let to_id = addrs.intern(f.to_pk)?;
                                funding_w.push(FundingOutRow {
                                    tx_id,
                                    ix_seq: tx_ix_seq,
                                    from_id,
                                    to_id,
                                    lamports: f.lamports,
                                    ix_kind: ix_kind_id(f.ix_kind),
                                    is_cpi: f.is_cpi,
                                })?;
                                tx_ix_seq = tx_ix_seq.saturating_add(1);
                                funding_count += 1;
                            }
                        } else if pid == TOKEN_PROGRAM_BYTES || pid == TOKEN_2022_PROGRAM_BYTES {
                            if let Some(mut st) = decode_spl_transfer(
                                pid == TOKEN_2022_PROGRAM_BYTES,
                                in_ix.accs,
                                in_ix.data,
                                &all_keys,
                                &meta.pre_token_bals,
                                &meta.post_token_bals,
                                args.min_stable_raw,
                                args.min_funding_lamports,
                                true,
                            ) {
                                st.ix_seq = tx_ix_seq;
                                tx_ix_seq = tx_ix_seq.saturating_add(1);
                                if st.is_major || args.track_all_spl {
                                    let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                                    let mint_id = addrs.intern(st.mint_pk)?;
                                    let from_id = addrs.intern(st.from_pk)?;
                                    let to_id = addrs.intern(st.to_pk)?;
                                    spl_w.push(SplTransferOutRow {
                                        tx_id,
                                        ix_seq: st.ix_seq,
                                        mint_id,
                                        from_id,
                                        to_id,
                                        amount: st.amount,
                                        decimals: st.decimals,
                                        ix_kind: st.ix_kind,
                                        is_cpi: st.is_cpi,
                                    })?;
                                    spl_count += 1;
                                } else {
                                    pending_spl.push(st);
                                }
                            } else if let Some(lp) = decode_spl_lp_event(
                                pid == TOKEN_2022_PROGRAM_BYTES,
                                in_ix.accs,
                                in_ix.data,
                                &all_keys,
                                &meta.pre_token_bals,
                                &meta.post_token_bals,
                                true,
                            ) {
                                let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                                let mint_id = addrs.intern(lp.mint_pk)?;
                                let owner_id = addrs.intern(lp.owner_pk)?;
                                lp_w.push(LpEventOutRow {
                                    tx_id,
                                    ix_seq: tx_ix_seq,
                                    mint_id,
                                    owner_id,
                                    amount: lp.amount,
                                    decimals: lp.decimals,
                                    ix_kind: lp.ix_kind,
                                    is_burn: lp.is_burn,
                                    is_cpi: lp.is_cpi,
                                })?;
                                tx_ix_seq = tx_ix_seq.saturating_add(1);
                                lp_count += 1;
                            }
                        } else if let Some(dex) = Dex::from_bytes(pid) {
                            if dex == Dex::MeteoraDlmm
                                && tx_ok
                                && in_ix.data.len() >= 145
                                && in_ix.data[..8] == ANCHOR_EVENT_IX_TAG
                                && in_ix.data[8..16] == DISC_METEORA_SWAP
                            {
                                if let Some(mut row) =
                                    decode_meteora_swap(in_ix.data, &swap_ctx, true)
                                {
                                    if let Some(k) = meteora_event_key(in_ix.data) {
                                        *meteora_cpi_counts.entry(k).or_insert(0) += 1;
                                    }
                                    let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                                    row.swap_idx = tx_swap_idx;
                                    tx_swap_idx = tx_swap_idx.saturating_add(1);
                                    emit_swap(row, tx_id, &mut addrs, &mut swaps_w, &mut swaps_raw_w)?;
                                    swap_count += 1;
                                }
                            }
                            if let Some(pc) = decode_pool_create(
                                dex,
                                in_ix.accs,
                                in_ix.data,
                                &all_keys,
                                signer_pk,
                                true,
                            ) {
                                let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                                let pool_id = addrs.intern(pc.pool_pk)?;
                                let dev_id = addrs.intern(pc.dev_pk)?;
                                creates_w.push(PoolCreateOutRow {
                                    tx_id,
                                    dex: pc.dex_id,
                                    pool_id,
                                    dev_id,
                                    is_cpi: pc.is_cpi,
                                })?;
                                create_count += 1;
                            }
                        }
                    }
                }
            }
            for grp in meta.inner_groups.iter().filter(|g| g.index >= tx.ixs.len()) {
                for in_ix in &grp.ixs {
                    if in_ix.pid_idx >= all_keys.len() {
                        continue;
                    }
                    let pid = all_keys[in_ix.pid_idx];
                    if pid == SYSTEM_PROGRAM {
                        if let Some(f) = decode_system_funding(
                            in_ix.accs,
                            in_ix.data,
                            &all_keys,
                            args.min_funding_lamports,
                            true,
                        ) {
                            let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                            let from_id = addrs.intern(f.from_pk)?;
                            let to_id = addrs.intern(f.to_pk)?;
                            funding_w.push(FundingOutRow {
                                tx_id,
                                ix_seq: tx_ix_seq,
                                from_id,
                                to_id,
                                lamports: f.lamports,
                                ix_kind: ix_kind_id(f.ix_kind),
                                is_cpi: f.is_cpi,
                            })?;
                            tx_ix_seq = tx_ix_seq.saturating_add(1);
                            funding_count += 1;
                        }
                    } else if pid == TOKEN_PROGRAM_BYTES || pid == TOKEN_2022_PROGRAM_BYTES {
                        if let Some(mut st) = decode_spl_transfer(
                            pid == TOKEN_2022_PROGRAM_BYTES,
                            in_ix.accs,
                            in_ix.data,
                            &all_keys,
                            &meta.pre_token_bals,
                            &meta.post_token_bals,
                            args.min_stable_raw,
                            args.min_funding_lamports,
                            true,
                        ) {
                            st.ix_seq = tx_ix_seq;
                            tx_ix_seq = tx_ix_seq.saturating_add(1);
                            if st.is_major || args.track_all_spl {
                                let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                                let mint_id = addrs.intern(st.mint_pk)?;
                                let from_id = addrs.intern(st.from_pk)?;
                                let to_id = addrs.intern(st.to_pk)?;
                                spl_w.push(SplTransferOutRow {
                                    tx_id,
                                    ix_seq: st.ix_seq,
                                    mint_id,
                                    from_id,
                                    to_id,
                                    amount: st.amount,
                                    decimals: st.decimals,
                                    ix_kind: st.ix_kind,
                                    is_cpi: st.is_cpi,
                                })?;
                                spl_count += 1;
                            } else {
                                pending_spl.push(st);
                            }
                        } else if let Some(lp) = decode_spl_lp_event(
                            pid == TOKEN_2022_PROGRAM_BYTES,
                            in_ix.accs,
                            in_ix.data,
                            &all_keys,
                            &meta.pre_token_bals,
                            &meta.post_token_bals,
                            true,
                        ) {
                            let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                            let mint_id = addrs.intern(lp.mint_pk)?;
                            let owner_id = addrs.intern(lp.owner_pk)?;
                            lp_w.push(LpEventOutRow {
                                tx_id,
                                ix_seq: tx_ix_seq,
                                mint_id,
                                owner_id,
                                amount: lp.amount,
                                decimals: lp.decimals,
                                ix_kind: lp.ix_kind,
                                is_burn: lp.is_burn,
                                is_cpi: lp.is_cpi,
                            })?;
                            tx_ix_seq = tx_ix_seq.saturating_add(1);
                            lp_count += 1;
                        }
                    } else if let Some(dex) = Dex::from_bytes(pid) {
                        if dex == Dex::MeteoraDlmm
                            && tx_ok
                            && in_ix.data.len() >= 145
                            && in_ix.data[..8] == ANCHOR_EVENT_IX_TAG
                            && in_ix.data[8..16] == DISC_METEORA_SWAP
                        {
                            if let Some(mut row) =
                                decode_meteora_swap(in_ix.data, &swap_ctx, true)
                            {
                                if let Some(k) = meteora_event_key(in_ix.data) {
                                    *meteora_cpi_counts.entry(k).or_insert(0) += 1;
                                }
                                let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                                row.swap_idx = tx_swap_idx;
                                tx_swap_idx = tx_swap_idx.saturating_add(1);
                                emit_swap(row, tx_id, &mut addrs, &mut swaps_w, &mut swaps_raw_w)?;
                                swap_count += 1;
                            }
                        }
                        if let Some(pc) = decode_pool_create(
                            dex,
                            in_ix.accs,
                            in_ix.data,
                            &all_keys,
                            signer_pk,
                            true,
                        ) {
                            let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                            let pool_id = addrs.intern(pc.pool_pk)?;
                            let dev_id = addrs.intern(pc.dev_pk)?;
                            creates_w.push(PoolCreateOutRow {
                                tx_id,
                                dex: pc.dex_id,
                                pool_id,
                                dev_id,
                                is_cpi: pc.is_cpi,
                            })?;
                            create_count += 1;
                        }
                    }
                }
            }

            // Log-based swap events (successful DEX txs)
            if dex_mask != 0 && tx_ok && !meta.logs.is_empty() {
                swaps_tmp.clear();
                parse_logs_for_swaps(
                    &meta.logs,
                    &swap_ctx,
                    &ray_v4_pools,
                    &mut meteora_cpi_counts,
                    &mut swaps_tmp,
                );
                for mut row in swaps_tmp.drain(..) {
                    if tx_block_ts_override.is_none() && row.block_ts.is_some() {
                        tx_block_ts_override = row.block_ts;
                    }
                    let tx_id = ensure_tx_id(&mut cur_tx_id, &mut next_tx_id)?;
                    row.swap_idx = tx_swap_idx;
                    tx_swap_idx = tx_swap_idx.saturating_add(1);
                    emit_swap(row, tx_id, &mut addrs, &mut swaps_w, &mut swaps_raw_w)?;
                    swap_count += 1;
                }
            }

            if let Some(tx_id) = cur_tx_id {
                for st in pending_spl.drain(..) {
                    let mint_id = addrs.intern(st.mint_pk)?;
                    let from_id = addrs.intern(st.from_pk)?;
                    let to_id = addrs.intern(st.to_pk)?;
                    spl_w.push(SplTransferOutRow {
                        tx_id,
                        ix_seq: st.ix_seq,
                        mint_id,
                        from_id,
                        to_id,
                        amount: st.amount,
                        decimals: st.decimals,
                        ix_kind: st.ix_kind,
                        is_cpi: st.is_cpi,
                    })?;
                    spl_count += 1;
                }
            }
            // Emit exactly one `txs` row iff this tx emitted at least one swap/funding/create/spl row.
            if let Some(tx_id) = cur_tx_id {
                let mut sig = [0u8; 64];
                if tx.sig0.len() == 64 {
                    sig.copy_from_slice(tx.sig0);
                }
                let signer_id = addrs.intern(signer_pk)?;
                let base_fee = 5000u64.saturating_mul(tx.num_req_sig as u64);
                let priority_fee = meta.fee.saturating_sub(base_fee);
                let router_flags = compute_router_flags(&all_keys);
                let num_ix = tx.ixs.len().min(u16::MAX as usize) as u16;
                let num_inner_ix = meta
                    .inner_groups
                    .iter()
                    .map(|g| g.ixs.len())
                    .sum::<usize>()
                    .min(u16::MAX as usize) as u16;
                txs_w.push(
                    TxOutRow {
                        tx_id,
                        slot,
                        tx_idx,
                        block_ts: tx_block_ts_override,
                        signer_id,
                        tx_ok,
                        tx_fee: meta.fee,
                        cu_consumed: meta.cu,
                        priority_fee,
                        jito_tip,
                        signer_sol_pre: meta.signer_sol_pre,
                        signer_sol_post: meta.signer_sol_post,
                        router_flags,
                        tx_ver: tx.tx_ver,
                        num_ix,
                        num_inner_ix,
                    },
                    &slot_ts,
                )?;
                txs_sig_w.push(tx_id, sig)?;
            }
        }

        if last_log.elapsed() >= Duration::from_secs(5) {
            let dt = t0.elapsed().as_secs_f64().max(0.001);
            let mb = bytes_read as f64 / (1024.0 * 1024.0);
            eprintln!(
                "[prog] bytes={:.1}MB ({:.1}MB/s) slots={} dup_slots={} txs={} emitted_txs={} addrs={} v1={} swaps={} funding={} spl={} creates={} parse_err={} zstd_fail={}",
                mb,
                mb / dt,
                slots_seen.len(),
                dup_slots,
                total_tx,
                next_tx_id,
                addrs.len(),
                v1_tx,
                swap_count,
                funding_count,
                spl_count,
                create_count,
                parse_err,
                meta_zstd_fail
            );
            last_log = Instant::now();
        }
    }

    input.finish(reached_max_bytes)?;

    let addrs_written = addrs.close()?;
    let txs_written = txs_w.close(&slot_ts)?;
    let txs_sig_written = txs_sig_w.close()?;
    let (swaps_written, per_dex) = swaps_w.close()?;
    let swaps_raw_written = swaps_raw_w.close()?;
    let funding_written = funding_w.close()?;
    let spl_written = spl_w.close()?;
    let lp_written = lp_w.close()?;
    eprintln!("[lp_events] rows_written={} counted={}", lp_written, lp_count);
    let creates_written = creates_w.close()?;

    let elapsed = t0.elapsed().as_secs_f64().max(0.001);
    let mb_read = bytes_read as f64 / (1024.0 * 1024.0);
    let addrs_bytes = fs::metadata(&addrs_path)?.len();
    let txs_bytes = fs::metadata(&txs_path)?.len();
    let txs_sig_bytes = fs::metadata(&txs_sig_path)?.len();
    let swaps_bytes = fs::metadata(&swaps_path)?.len();
    let swaps_raw_bytes = fs::metadata(&swaps_raw_path)?.len();
    let funding_bytes = fs::metadata(&funding_path)?.len();
    let spl_bytes = fs::metadata(&spl_path)?.len();
    let creates_bytes = fs::metadata(&creates_path)?.len();
    let total_hot = addrs_bytes + txs_bytes + swaps_bytes + funding_bytes + spl_bytes + creates_bytes;
    let total_cold = txs_sig_bytes + swaps_raw_bytes;
    let total_lossless = total_hot + total_cold;
    let scale_383gb = (383.0 * 1024.0 * 1024.0 * 1024.0) / (bytes_read.max(1) as f64);
    let mib = |b: u64| b as f64 / (1024.0 * 1024.0);
    let gib_proj = |b: u64| (b as f64 * scale_383gb) / (1024.0 * 1024.0 * 1024.0);

    println!("=== of_extract_rs v2 summary (epoch {}) ===", args.epoch);
    println!(
        "bytes_read={} ({:.2} MiB) elapsed={:.2}s throughput={:.2} MiB/s",
        bytes_read,
        mb_read,
        elapsed,
        mb_read / elapsed
    );
    println!(
        "slots={} dup_slots={} txs={} v1_tx={} parse_err={} meta_zstd_fail={} meta_empty={}",
        slots_seen.len(),
        dup_slots,
        total_tx,
        v1_tx,
        parse_err,
        meta_zstd_fail,
        meta_empty
    );
    println!("tables:");
    println!(
        "  addrs        rows={:<10} size={:8.3} MiB  proj_383G={:6.2} GiB",
        addrs_written,
        mib(addrs_bytes),
        gib_proj(addrs_bytes)
    );
    println!(
        "  txs          rows={:<10} size={:8.3} MiB  proj_383G={:6.2} GiB",
        txs_written,
        mib(txs_bytes),
        gib_proj(txs_bytes)
    );
    println!(
        "  txs_sig      rows={:<10} size={:8.3} MiB  proj_383G={:6.2} GiB",
        txs_sig_written,
        mib(txs_sig_bytes),
        gib_proj(txs_sig_bytes)
    );
    println!(
        "  swaps        rows={:<10} size={:8.3} MiB  proj_383G={:6.2} GiB",
        swaps_written,
        mib(swaps_bytes),
        gib_proj(swaps_bytes)
    );
    println!(
        "  swaps_raw    rows={:<10} size={:8.3} MiB  proj_383G={:6.2} GiB",
        swaps_raw_written,
        mib(swaps_raw_bytes),
        gib_proj(swaps_raw_bytes)
    );
    println!(
        "  spl_xfer     rows={:<10} size={:8.3} MiB  proj_383G={:6.2} GiB",
        spl_written,
        mib(spl_bytes),
        gib_proj(spl_bytes)
    );
    println!(
        "  funding      rows={:<10} size={:8.3} MiB  proj_383G={:6.2} GiB",
        funding_written,
        mib(funding_bytes),
        gib_proj(funding_bytes)
    );
    println!(
        "  pool_creates rows={:<10} size={:8.3} MiB  proj_383G={:6.2} GiB",
        creates_written,
        mib(creates_bytes),
        gib_proj(creates_bytes)
    );
    println!(
        "HOT tier:         {:8.3} MiB  proj_383G={:6.2} GiB",
        mib(total_hot),
        gib_proj(total_hot)
    );
    println!(
        "COLD tier:        {:8.3} MiB  proj_383G={:6.2} GiB",
        mib(total_cold),
        gib_proj(total_cold)
    );
    println!(
        "TOTAL (lossless): {:8.3} MiB  proj_383G={:6.2} GiB",
        mib(total_lossless),
        gib_proj(total_lossless)
    );
    println!("swaps_per_dex:");
    for d in Dex::ALL {
        let name = d.as_str();
        println!("  {:16} {}", name, per_dex.get(name).copied().unwrap_or(0));
    }
    Ok(())
}
