//! Streaming Compact Lossless v2 Parquet writers (ZSTD-12, 256k row groups,
//! dictionary encoding, atomic .tmp rename) for:
//!   - addrs_ep<N>.parquet
//!   - txs_ep<N>.parquet
//!   - txs_sig_ep<N>.parquet
//!   - swaps_ep<N>.parquet
//!   - swaps_raw_ep<N>.parquet
//!   - funding_ep<N>.parquet
//!   - pool_creates_ep<N>.parquet

use arrow_array::{
    ArrayRef, BinaryArray, BooleanArray, FixedSizeBinaryArray, Float64Array, Int64Array,
    RecordBatch, UInt16Array, UInt32Array, UInt64Array, UInt8Array,
};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const BATCH_SIZE: usize = 256 * 1024;

fn zstd12_props() -> WriterProperties {
    WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::try_new(12).unwrap()))
        .set_max_row_group_size(BATCH_SIZE)
        .set_dictionary_enabled(true)
        .build()
}

fn tmp_parquet_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    name.push(".tmp");
    path.with_file_name(name)
}

// ---------------------------------------------------------------------------
// 1. AddrsWriter (`addrs_ep<N>.parquet`) + AddrInterner
// ---------------------------------------------------------------------------

pub struct AddrInterner {
    map: HashMap<[u8; 32], u32>,
    writer: AddrsWriter,
}

impl AddrInterner {
    pub fn new(path: &Path) -> io::Result<Self> {
        let mut s = Self {
            map: HashMap::with_capacity(65_536),
            writer: AddrsWriter::new(path)?,
        };
        // Reserve addr_id=0 for SystemProgram ([0u8; 32]) so missing/empty pubkeys
        // never create dangling foreign keys.
        let _ = s.intern([0u8; 32])?;
        Ok(s)
    }

    #[inline]
    pub fn intern(&mut self, pk: [u8; 32]) -> io::Result<u32> {
        if let Some(&id) = self.map.get(&pk) {
            return Ok(id);
        }
        let id = u32::try_from(self.map.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "addr_id overflow (>u32::MAX)"))?;
        self.map.insert(pk, id);
        self.writer.push(id, pk)?;
        Ok(id)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn close(self) -> io::Result<u64> {
        self.writer.close()
    }
}

pub struct AddrsWriter {
    schema: Arc<Schema>,
    writer: ArrowWriter<File>,
    tmp_path: PathBuf,
    final_path: PathBuf,
    buf: Vec<(u32, [u8; 32])>,
    pub rows_written: u64,
}

impl AddrsWriter {
    pub fn new(path: &Path) -> io::Result<Self> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("addr_id", DataType::UInt32, false),
            Field::new("pubkey", DataType::FixedSizeBinary(32), false),
        ]));
        let tmp_path = tmp_parquet_path(path);
        let file = File::create(&tmp_path)?;
        let writer = ArrowWriter::try_new(file, schema.clone(), Some(zstd12_props()))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(Self {
            schema,
            writer,
            tmp_path,
            final_path: path.to_path_buf(),
            buf: Vec::with_capacity(BATCH_SIZE),
            rows_written: 0,
        })
    }

    pub fn push(&mut self, addr_id: u32, pubkey: [u8; 32]) -> io::Result<()> {
        self.buf.push((addr_id, pubkey));
        if self.buf.len() >= BATCH_SIZE {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let rows = std::mem::take(&mut self.buf);
        let n = rows.len();
        let ids = UInt32Array::from_iter_values(rows.iter().map(|r| r.0));
        let pks = FixedSizeBinaryArray::try_from_iter(rows.iter().map(|r| r.1.as_slice()))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let batch = RecordBatch::try_new(self.schema.clone(), vec![Arc::new(ids), Arc::new(pks)])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.writer
            .write(&batch)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.rows_written += n as u64;
        Ok(())
    }

    pub fn close(mut self) -> io::Result<u64> {
        self.flush()?;
        self.writer
            .close()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::rename(&self.tmp_path, &self.final_path)?;
        Ok(self.rows_written)
    }
}

// ---------------------------------------------------------------------------
// 2. TxsWriter (`txs_ep<N>.parquet`)
// ---------------------------------------------------------------------------

pub struct TxOutRow {
    pub tx_id: u32,
    pub slot: u64,
    pub tx_idx: u32,
    pub block_ts: Option<i64>,
    pub signer_id: u32,
    pub tx_ok: bool,
    pub tx_fee: u64,
    pub cu_consumed: Option<u64>,
    pub priority_fee: u64,
    pub jito_tip: u64,
    pub signer_sol_pre: Option<u64>,
    pub signer_sol_post: Option<u64>,
    pub router_flags: u16,
    pub tx_ver: u8,
    pub num_ix: u16,
    pub num_inner_ix: u16,
}

pub struct TxsWriter {
    schema: Arc<Schema>,
    writer: ArrowWriter<File>,
    tmp_path: PathBuf,
    final_path: PathBuf,
    buf: Vec<TxOutRow>,
    pub rows_written: u64,
}

impl TxsWriter {
    pub fn new(path: &Path) -> io::Result<Self> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("tx_id", DataType::UInt32, false),
            Field::new("slot", DataType::UInt64, false),
            Field::new("tx_idx", DataType::UInt32, false),
            Field::new("block_ts", DataType::Int64, true),
            Field::new("signer_id", DataType::UInt32, false),
            Field::new("tx_ok", DataType::Boolean, false),
            Field::new("tx_fee", DataType::UInt64, false),
            Field::new("cu_consumed", DataType::UInt64, true),
            Field::new("priority_fee", DataType::UInt64, false),
            Field::new("jito_tip", DataType::UInt64, false),
            Field::new("signer_sol_pre", DataType::UInt64, true),
            Field::new("signer_sol_post", DataType::UInt64, true),
            Field::new("router_flags", DataType::UInt16, false),
            Field::new("tx_ver", DataType::UInt8, false),
            Field::new("num_ix", DataType::UInt16, false),
            Field::new("num_inner_ix", DataType::UInt16, false),
        ]));
        let tmp_path = tmp_parquet_path(path);
        let file = File::create(&tmp_path)?;
        let writer = ArrowWriter::try_new(file, schema.clone(), Some(zstd12_props()))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(Self {
            schema,
            writer,
            tmp_path,
            final_path: path.to_path_buf(),
            buf: Vec::with_capacity(BATCH_SIZE),
            rows_written: 0,
        })
    }

    pub fn push(&mut self, row: TxOutRow, slot_ts: &HashMap<u64, i64>) -> io::Result<()> {
        self.buf.push(row);
        if self.buf.len() >= BATCH_SIZE {
            self.flush(slot_ts)?;
        }
        Ok(())
    }

    pub fn flush(&mut self, slot_ts: &HashMap<u64, i64>) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let rows = std::mem::take(&mut self.buf);
        let n = rows.len();
        let cols: Vec<ArrayRef> = vec![
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.tx_id))),
            Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.slot))),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.tx_idx))),
            Arc::new(Int64Array::from_iter(
                rows.iter().map(|r| r.block_ts.or_else(|| slot_ts.get(&r.slot).copied())),
            )),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.signer_id))),
            Arc::new(BooleanArray::from_iter(rows.iter().map(|r| Some(r.tx_ok)))),
            Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.tx_fee))),
            Arc::new(UInt64Array::from_iter(rows.iter().map(|r| r.cu_consumed))),
            Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.priority_fee))),
            Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.jito_tip))),
            Arc::new(UInt64Array::from_iter(rows.iter().map(|r| r.signer_sol_pre))),
            Arc::new(UInt64Array::from_iter(rows.iter().map(|r| r.signer_sol_post))),
            Arc::new(UInt16Array::from_iter_values(rows.iter().map(|r| r.router_flags))),
            Arc::new(UInt8Array::from_iter_values(rows.iter().map(|r| r.tx_ver))),
            Arc::new(UInt16Array::from_iter_values(rows.iter().map(|r| r.num_ix))),
            Arc::new(UInt16Array::from_iter_values(rows.iter().map(|r| r.num_inner_ix))),
        ];
        let batch = RecordBatch::try_new(self.schema.clone(), cols)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.writer
            .write(&batch)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.rows_written += n as u64;
        Ok(())
    }

    pub fn close(mut self, slot_ts: &HashMap<u64, i64>) -> io::Result<u64> {
        self.flush(slot_ts)?;
        self.writer
            .close()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::rename(&self.tmp_path, &self.final_path)?;
        Ok(self.rows_written)
    }
}

// ---------------------------------------------------------------------------
// 2b. TxsSigWriter (`txs_sig_ep<N>.parquet`) - Cold tier
// ---------------------------------------------------------------------------

pub struct TxsSigWriter {
    schema: Arc<Schema>,
    writer: ArrowWriter<File>,
    tmp_path: PathBuf,
    final_path: PathBuf,
    buf: Vec<(u32, [u8; 64])>,
    pub rows_written: u64,
}

impl TxsSigWriter {
    pub fn new(path: &Path) -> io::Result<Self> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("tx_id", DataType::UInt32, false),
            Field::new("sig", DataType::FixedSizeBinary(64), false),
        ]));
        let tmp_path = tmp_parquet_path(path);
        let file = File::create(&tmp_path)?;
        let writer = ArrowWriter::try_new(file, schema.clone(), Some(zstd12_props()))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(Self {
            schema,
            writer,
            tmp_path,
            final_path: path.to_path_buf(),
            buf: Vec::with_capacity(BATCH_SIZE),
            rows_written: 0,
        })
    }

    pub fn push(&mut self, tx_id: u32, sig: [u8; 64]) -> io::Result<()> {
        self.buf.push((tx_id, sig));
        if self.buf.len() >= BATCH_SIZE {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let rows = std::mem::take(&mut self.buf);
        let n = rows.len();
        let sigs = FixedSizeBinaryArray::try_from_iter(rows.iter().map(|r| r.1.as_slice()))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let cols: Vec<ArrayRef> = vec![
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.0))),
            Arc::new(sigs),
        ];
        let batch = RecordBatch::try_new(self.schema.clone(), cols)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.writer
            .write(&batch)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.rows_written += n as u64;
        Ok(())
    }

    pub fn close(mut self) -> io::Result<u64> {
        self.flush()?;
        self.writer
            .close()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::rename(&self.tmp_path, &self.final_path)?;
        Ok(self.rows_written)
    }
}

// ---------------------------------------------------------------------------
// 3. SwapsWriter (`swaps_ep<N>.parquet`)
// ---------------------------------------------------------------------------

pub struct SwapOutRow {
    pub slot: u64,   // sort key only
    pub tx_idx: u32, // sort key only
    pub tx_id: u32,
    pub swap_idx: u16,
    pub dex: u8,
    pub dex_name: &'static str, // stats only
    pub pool_id: u32,
    pub in_mint_id: u32,
    pub out_mint_id: u32,
    pub orientation: u8,
    pub is_buy: Option<bool>,
    pub is_cpi: bool,
    pub is_t22: bool,
    pub vsol_drained: bool,
    pub has_tf_hint: bool,
    pub token_decimals: Option<u8>,
    pub amount_in: u64,
    pub amount_out: u64,
    pub fee_in: u64,
    pub fee_out: u64,
    pub vsol: Option<f64>,
    pub vtok: Option<f64>,
    pub px: Option<f64>,
}

pub struct SwapsWriter {
    schema: Arc<Schema>,
    writer: ArrowWriter<File>,
    tmp_path: PathBuf,
    final_path: PathBuf,
    buf: Vec<SwapOutRow>,
    pub rows_written: u64,
    pub per_dex: HashMap<&'static str, u64>,
}

impl SwapsWriter {
    pub fn new(path: &Path) -> io::Result<Self> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("tx_id", DataType::UInt32, false),
            Field::new("swap_idx", DataType::UInt16, false),
            Field::new("dex", DataType::UInt8, false),
            Field::new("pool_id", DataType::UInt32, false),
            Field::new("in_mint_id", DataType::UInt32, false),
            Field::new("out_mint_id", DataType::UInt32, false),
            Field::new("orientation", DataType::UInt8, false),
            Field::new("is_buy", DataType::Boolean, true),
            Field::new("is_cpi", DataType::Boolean, false),
            Field::new("is_t22", DataType::Boolean, false),
            Field::new("vsol_drained", DataType::Boolean, false),
            Field::new("has_tf_hint", DataType::Boolean, false),
            Field::new("token_decimals", DataType::UInt8, true),
            Field::new("amount_in", DataType::UInt64, false),
            Field::new("amount_out", DataType::UInt64, false),
            Field::new("fee_in", DataType::UInt64, false),
            Field::new("fee_out", DataType::UInt64, false),
            Field::new("vsol", DataType::Float64, true),
            Field::new("vtok", DataType::Float64, true),
            Field::new("px", DataType::Float64, true),
        ]));
        let tmp_path = tmp_parquet_path(path);
        let file = File::create(&tmp_path)?;
        let writer = ArrowWriter::try_new(file, schema.clone(), Some(zstd12_props()))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(Self {
            schema,
            writer,
            tmp_path,
            final_path: path.to_path_buf(),
            buf: Vec::with_capacity(BATCH_SIZE),
            rows_written: 0,
            per_dex: HashMap::new(),
        })
    }

    pub fn push(&mut self, row: SwapOutRow) -> io::Result<()> {
        *self.per_dex.entry(row.dex_name).or_insert(0) += 1;
        self.buf.push(row);
        if self.buf.len() >= BATCH_SIZE {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let mut rows = std::mem::take(&mut self.buf);
        let n = rows.len();
        // Sort inside batch for massive ZSTD / RLE / delta compression.
        rows.sort_unstable_by_key(|r| (r.dex, r.pool_id, r.slot, r.tx_idx, r.swap_idx));
        let cols: Vec<ArrayRef> = vec![
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.tx_id))),
            Arc::new(UInt16Array::from_iter_values(rows.iter().map(|r| r.swap_idx))),
            Arc::new(UInt8Array::from_iter_values(rows.iter().map(|r| r.dex))),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.pool_id))),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.in_mint_id))),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.out_mint_id))),
            Arc::new(UInt8Array::from_iter_values(rows.iter().map(|r| r.orientation))),
            Arc::new(BooleanArray::from_iter(rows.iter().map(|r| r.is_buy))),
            Arc::new(BooleanArray::from_iter(rows.iter().map(|r| Some(r.is_cpi)))),
            Arc::new(BooleanArray::from_iter(rows.iter().map(|r| Some(r.is_t22)))),
            Arc::new(BooleanArray::from_iter(rows.iter().map(|r| Some(r.vsol_drained)))),
            Arc::new(BooleanArray::from_iter(rows.iter().map(|r| Some(r.has_tf_hint)))),
            Arc::new(UInt8Array::from_iter(rows.iter().map(|r| r.token_decimals))),
            Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.amount_in))),
            Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.amount_out))),
            Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.fee_in))),
            Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.fee_out))),
            Arc::new(Float64Array::from_iter(rows.iter().map(|r| r.vsol))),
            Arc::new(Float64Array::from_iter(rows.iter().map(|r| r.vtok))),
            Arc::new(Float64Array::from_iter(rows.iter().map(|r| r.px))),
        ];
        let batch = RecordBatch::try_new(self.schema.clone(), cols)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.writer
            .write(&batch)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.rows_written += n as u64;
        Ok(())
    }

    pub fn close(mut self) -> io::Result<(u64, HashMap<&'static str, u64>)> {
        self.flush()?;
        self.writer
            .close()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::rename(&self.tmp_path, &self.final_path)?;
        Ok((self.rows_written, self.per_dex))
    }
}

// ---------------------------------------------------------------------------
// 4. SwapsRawWriter (`swaps_raw_ep<N>.parquet`)
// ---------------------------------------------------------------------------

pub struct SwapsRawWriter {
    schema: Arc<Schema>,
    writer: ArrowWriter<File>,
    tmp_path: PathBuf,
    final_path: PathBuf,
    buf: Vec<(u32, u16, Vec<u8>)>,
    pub rows_written: u64,
}

impl SwapsRawWriter {
    pub fn new(path: &Path) -> io::Result<Self> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("tx_id", DataType::UInt32, false),
            Field::new("swap_idx", DataType::UInt16, false),
            Field::new("raw_event", DataType::Binary, false),
        ]));
        let tmp_path = tmp_parquet_path(path);
        let file = File::create(&tmp_path)?;
        let writer = ArrowWriter::try_new(file, schema.clone(), Some(zstd12_props()))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(Self {
            schema,
            writer,
            tmp_path,
            final_path: path.to_path_buf(),
            buf: Vec::with_capacity(BATCH_SIZE),
            rows_written: 0,
        })
    }

    pub fn push(&mut self, tx_id: u32, swap_idx: u16, raw_event: Vec<u8>) -> io::Result<()> {
        self.buf.push((tx_id, swap_idx, raw_event));
        if self.buf.len() >= BATCH_SIZE {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let mut rows = std::mem::take(&mut self.buf);
        let n = rows.len();
        rows.sort_unstable_by_key(|r| (r.0, r.1));
        let cols: Vec<ArrayRef> = vec![
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.0))),
            Arc::new(UInt16Array::from_iter_values(rows.iter().map(|r| r.1))),
            Arc::new(BinaryArray::from_iter_values(rows.iter().map(|r| r.2.as_slice()))),
        ];
        let batch = RecordBatch::try_new(self.schema.clone(), cols)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.writer
            .write(&batch)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.rows_written += n as u64;
        Ok(())
    }

    pub fn close(mut self) -> io::Result<u64> {
        self.flush()?;
        self.writer
            .close()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::rename(&self.tmp_path, &self.final_path)?;
        Ok(self.rows_written)
    }
}

// ---------------------------------------------------------------------------
// 5. FundingWriter (`funding_ep<N>.parquet`)
// ---------------------------------------------------------------------------

pub struct FundingOutRow {
    pub tx_id: u32,
    pub ix_seq: u16,
    pub from_id: u32,
    pub to_id: u32,
    pub lamports: u64,
    pub ix_kind: u8,
    pub is_cpi: bool,
}

pub struct FundingWriter {
    schema: Arc<Schema>,
    writer: ArrowWriter<File>,
    tmp_path: PathBuf,
    final_path: PathBuf,
    buf: Vec<FundingOutRow>,
    pub rows_written: u64,
}

impl FundingWriter {
    pub fn new(path: &Path) -> io::Result<Self> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("tx_id", DataType::UInt32, false),
            Field::new("ix_seq", DataType::UInt16, false),
            Field::new("from_id", DataType::UInt32, false),
            Field::new("to_id", DataType::UInt32, false),
            Field::new("lamports", DataType::UInt64, false),
            Field::new("ix_kind", DataType::UInt8, false),
            Field::new("is_cpi", DataType::Boolean, false),
        ]));
        let tmp_path = tmp_parquet_path(path);
        let file = File::create(&tmp_path)?;
        let writer = ArrowWriter::try_new(file, schema.clone(), Some(zstd12_props()))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(Self {
            schema,
            writer,
            tmp_path,
            final_path: path.to_path_buf(),
            buf: Vec::with_capacity(BATCH_SIZE),
            rows_written: 0,
        })
    }

    pub fn push(&mut self, row: FundingOutRow) -> io::Result<()> {
        self.buf.push(row);
        if self.buf.len() >= BATCH_SIZE {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let mut rows = std::mem::take(&mut self.buf);
        let n = rows.len();
        rows.sort_unstable_by_key(|r| (r.from_id, r.to_id, r.tx_id, r.ix_seq));
        let cols: Vec<ArrayRef> = vec![
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.tx_id))),
            Arc::new(UInt16Array::from_iter_values(rows.iter().map(|r| r.ix_seq))),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.from_id))),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.to_id))),
            Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.lamports))),
            Arc::new(UInt8Array::from_iter_values(rows.iter().map(|r| r.ix_kind))),
            Arc::new(BooleanArray::from_iter(rows.iter().map(|r| Some(r.is_cpi)))),
        ];
        let batch = RecordBatch::try_new(self.schema.clone(), cols)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.writer
            .write(&batch)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.rows_written += n as u64;
        Ok(())
    }

    pub fn close(mut self) -> io::Result<u64> {
        self.flush()?;
        self.writer
            .close()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::rename(&self.tmp_path, &self.final_path)?;
        Ok(self.rows_written)
    }
}

// ---------------------------------------------------------------------------
// 6. PoolCreatesWriter (`pool_creates_ep<N>.parquet`)
// ---------------------------------------------------------------------------

pub struct PoolCreateOutRow {
    pub tx_id: u32,
    pub dex: u8,
    pub pool_id: u32,
    pub dev_id: u32,
    pub is_cpi: bool,
}

pub struct PoolCreatesWriter {
    schema: Arc<Schema>,
    writer: ArrowWriter<File>,
    tmp_path: PathBuf,
    final_path: PathBuf,
    buf: Vec<PoolCreateOutRow>,
    pub rows_written: u64,
}

impl PoolCreatesWriter {
    pub fn new(path: &Path) -> io::Result<Self> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("tx_id", DataType::UInt32, false),
            Field::new("dex", DataType::UInt8, false),
            Field::new("pool_id", DataType::UInt32, false),
            Field::new("dev_id", DataType::UInt32, false),
            Field::new("is_cpi", DataType::Boolean, false),
        ]));
        let tmp_path = tmp_parquet_path(path);
        let file = File::create(&tmp_path)?;
        let writer = ArrowWriter::try_new(file, schema.clone(), Some(zstd12_props()))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(Self {
            schema,
            writer,
            tmp_path,
            final_path: path.to_path_buf(),
            buf: Vec::with_capacity(16_384),
            rows_written: 0,
        })
    }

    pub fn push(&mut self, row: PoolCreateOutRow) -> io::Result<()> {
        self.buf.push(row);
        if self.buf.len() >= 16_384 {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let rows = std::mem::take(&mut self.buf);
        let n = rows.len();
        let cols: Vec<ArrayRef> = vec![
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.tx_id))),
            Arc::new(UInt8Array::from_iter_values(rows.iter().map(|r| r.dex))),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.pool_id))),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.dev_id))),
            Arc::new(BooleanArray::from_iter(rows.iter().map(|r| Some(r.is_cpi)))),
        ];
        let batch = RecordBatch::try_new(self.schema.clone(), cols)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.writer
            .write(&batch)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.rows_written += n as u64;
        Ok(())
    }

    pub fn close(mut self) -> io::Result<u64> {
        self.flush()?;
        self.writer
            .close()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::rename(&self.tmp_path, &self.final_path)?;
        Ok(self.rows_written)
    }
}

// ---------------------------------------------------------------------------
// 7. SplTransferWriter (`spl_transfers_ep<N>.parquet`)
// ---------------------------------------------------------------------------

pub struct SplTransferOutRow {
    pub tx_id: u32,
    pub ix_seq: u16,
    pub mint_id: u32,
    pub from_id: u32,
    pub to_id: u32,
    pub amount: u64,
    pub decimals: u8,
    pub ix_kind: u8,
    pub is_cpi: bool,
}

pub struct SplTransferWriter {
    schema: Arc<Schema>,
    writer: ArrowWriter<File>,
    tmp_path: PathBuf,
    final_path: PathBuf,
    buf: Vec<SplTransferOutRow>,
    pub rows_written: u64,
}

impl SplTransferWriter {
    pub fn new(path: &Path) -> io::Result<Self> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("tx_id", DataType::UInt32, false),
            Field::new("ix_seq", DataType::UInt16, false),
            Field::new("mint_id", DataType::UInt32, false),
            Field::new("from_id", DataType::UInt32, false),
            Field::new("to_id", DataType::UInt32, false),
            Field::new("amount", DataType::UInt64, false),
            Field::new("decimals", DataType::UInt8, false),
            Field::new("ix_kind", DataType::UInt8, false),
            Field::new("is_cpi", DataType::Boolean, false),
        ]));
        let tmp_path = tmp_parquet_path(path);
        let file = File::create(&tmp_path)?;
        let writer = ArrowWriter::try_new(file, schema.clone(), Some(zstd12_props()))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(Self {
            schema,
            writer,
            tmp_path,
            final_path: path.to_path_buf(),
            buf: Vec::with_capacity(BATCH_SIZE),
            rows_written: 0,
        })
    }

    pub fn push(&mut self, row: SplTransferOutRow) -> io::Result<()> {
        self.buf.push(row);
        if self.buf.len() >= BATCH_SIZE {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let mut rows = std::mem::take(&mut self.buf);
        let n = rows.len();
        rows.sort_unstable_by_key(|r| (r.mint_id, r.from_id, r.to_id, r.tx_id, r.ix_seq));
        let cols: Vec<ArrayRef> = vec![
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.tx_id))),
            Arc::new(UInt16Array::from_iter_values(rows.iter().map(|r| r.ix_seq))),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.mint_id))),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.from_id))),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.to_id))),
            Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.amount))),
            Arc::new(UInt8Array::from_iter_values(rows.iter().map(|r| r.decimals))),
            Arc::new(UInt8Array::from_iter_values(rows.iter().map(|r| r.ix_kind))),
            Arc::new(BooleanArray::from_iter(rows.iter().map(|r| Some(r.is_cpi)))),
        ];
        let batch = RecordBatch::try_new(self.schema.clone(), cols)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.writer
            .write(&batch)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.rows_written += n as u64;
        Ok(())
    }

    pub fn close(mut self) -> io::Result<u64> {
        self.flush()?;
        self.writer
            .close()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::rename(&self.tmp_path, &self.final_path)?;
        Ok(self.rows_written)
    }
}

// ---------------------------------------------------------------------------
// 8. LpEventWriter (`lp_events_ep<N>.parquet`)
// ---------------------------------------------------------------------------

pub struct LpEventOutRow {
    pub tx_id: u32,
    pub ix_seq: u16,
    pub mint_id: u32,
    pub owner_id: u32,
    pub amount: u64,
    pub decimals: u8,
    pub ix_kind: u8,
    pub is_burn: bool,
    pub is_cpi: bool,
}

pub struct LpEventWriter {
    schema: Arc<Schema>,
    writer: ArrowWriter<File>,
    tmp_path: PathBuf,
    final_path: PathBuf,
    buf: Vec<LpEventOutRow>,
    pub rows_written: u64,
}

impl LpEventWriter {
    pub fn new(path: &Path) -> io::Result<Self> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("tx_id", DataType::UInt32, false),
            Field::new("ix_seq", DataType::UInt16, false),
            Field::new("mint_id", DataType::UInt32, false),
            Field::new("owner_id", DataType::UInt32, false),
            Field::new("amount", DataType::UInt64, false),
            Field::new("decimals", DataType::UInt8, false),
            Field::new("ix_kind", DataType::UInt8, false),
            Field::new("is_burn", DataType::Boolean, false),
            Field::new("is_cpi", DataType::Boolean, false),
        ]));
        let tmp_path = tmp_parquet_path(path);
        let file = File::create(&tmp_path)?;
        let writer = ArrowWriter::try_new(file, schema.clone(), Some(zstd12_props()))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(Self {
            schema,
            writer,
            tmp_path,
            final_path: path.to_path_buf(),
            buf: Vec::with_capacity(BATCH_SIZE),
            rows_written: 0,
        })
    }

    pub fn push(&mut self, row: LpEventOutRow) -> io::Result<()> {
        self.buf.push(row);
        if self.buf.len() >= BATCH_SIZE {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let mut rows = std::mem::take(&mut self.buf);
        let n = rows.len();
        rows.sort_unstable_by_key(|r| (r.mint_id, r.tx_id, r.ix_seq));
        let cols: Vec<ArrayRef> = vec![
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.tx_id))),
            Arc::new(UInt16Array::from_iter_values(rows.iter().map(|r| r.ix_seq))),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.mint_id))),
            Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.owner_id))),
            Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.amount))),
            Arc::new(UInt8Array::from_iter_values(rows.iter().map(|r| r.decimals))),
            Arc::new(UInt8Array::from_iter_values(rows.iter().map(|r| r.ix_kind))),
            Arc::new(BooleanArray::from_iter(rows.iter().map(|r| Some(r.is_burn)))),
            Arc::new(BooleanArray::from_iter(rows.iter().map(|r| Some(r.is_cpi)))),
        ];
        let batch = RecordBatch::try_new(self.schema.clone(), cols)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.writer
            .write(&batch)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.rows_written += n as u64;
        Ok(())
    }

    pub fn close(mut self) -> io::Result<u64> {
        self.flush()?;
        self.writer
            .close()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::rename(&self.tmp_path, &self.final_path)?;
        Ok(self.rows_written)
    }
}
