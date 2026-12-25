//! Verified binary decoders for Old Faithful CARv1 archives, DAG-CBOR IPLD
//! tuples, Solana TransactionStatusMeta protobuf, legacy/v0/0x81 SIMD-0385 v1
//! transaction wire format, 7-DEX swap events, pool creates, and SystemProgram
//! native SOL funding transfers.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{self, Read};

pub const MAX_CBOR_DEPTH: usize = 32;
pub const MAX_TX_KEYS: usize = 256;
pub const MAX_TX_IXS: usize = 1024;
pub type MeteoraEventKey = ([u8; 32], u64, u64, i32, i32);

pub const SYSTEM_PROGRAM: [u8; 32] = [0u8; 32];

// Canonical 8 Jito mainnet tip accounts
const JITO_TIP_ACCOUNTS: [[u8; 32]; 8] = [
    // 96gYZGLnJYVFmbjzopPSU6QiEV5fGqZNyN9nmNhvrZU5
    [0x78, 0x52, 0x1c, 0xb1, 0x79, 0xce, 0xbb, 0x85, 0x89, 0xb5, 0x56, 0xa2, 0xd5, 0xec, 0x94, 0xd2, 0x49, 0x86, 0x82, 0xfd, 0xf9, 0xbb, 0x2a, 0xf5, 0xad, 0x64, 0xe4, 0x91, 0xcc, 0x41, 0x53, 0xda],
    // HFqU5x63VTqvQss8hp11i4wVV8bD44PvwucfZ2bU7gRe
    [0xf1, 0x87, 0xec, 0x87, 0xd1, 0xf7, 0x45, 0xcb, 0x3a, 0x03, 0x38, 0x4a, 0x26, 0xa6, 0x9e, 0xda, 0x0c, 0xa2, 0xd1, 0xaa, 0x0f, 0x41, 0xe4, 0x24, 0x16, 0x37, 0x7e, 0x91, 0xff, 0x5b, 0x5d, 0x31],
    // Cw8CFyM9FkoMi7K7Crf6HNQqf4uEMzpKw6QNghXLvLkY
    [0xb1, 0x4e, 0x0d, 0xe5, 0x5e, 0x9f, 0xba, 0x86, 0x39, 0x6e, 0xbf, 0xd5, 0x48, 0xcf, 0xf8, 0xc9, 0x20, 0x11, 0xea, 0xc7, 0xb7, 0x5b, 0xaa, 0x9b, 0x2d, 0x9c, 0x6a, 0x86, 0xf5, 0xa1, 0x71, 0x41],
    // ADaUMid9yfUytqMBgopwjb2DTLSLLWDMFf4t6U82o6QY
    [0x88, 0xf1, 0xff, 0xa3, 0xa2, 0xdf, 0xe6, 0x17, 0xbd, 0xc4, 0xe3, 0x57, 0x32, 0x51, 0xa3, 0x22, 0xe3, 0xfc, 0xae, 0x7c, 0x38, 0xfb, 0x07, 0x7a, 0x8d, 0x85, 0xf5, 0xcc, 0x23, 0x6a, 0x44, 0xe9],
    // DfXygSm4jCyNCybVYYK6DwvWqjKee8pbDmJGcLWNDXjh
    [0xbc, 0x2b, 0x57, 0x06, 0x5e, 0xf1, 0xdd, 0x66, 0x54, 0x30, 0xbe, 0x60, 0x6b, 0xa6, 0x59, 0x6c, 0x02, 0x95, 0x30, 0x1b, 0xad, 0xef, 0x8b, 0x5a, 0xfc, 0x41, 0x01, 0x41, 0x50, 0xf4, 0x12, 0x74],
    // ADuUkR4vqLUMWXxW9gh6D6L8pMSawimctcNZ5pGwDcEt
    [0x89, 0x07, 0x7d, 0x55, 0xa5, 0xbb, 0x13, 0x30, 0x76, 0x3e, 0xb7, 0x67, 0xf5, 0x5e, 0xc0, 0x77, 0xb4, 0x1a, 0x0d, 0x07, 0x5f, 0x7d, 0xe1, 0xd7, 0x3f, 0xba, 0xca, 0x3c, 0x63, 0xd5, 0x54, 0x71],
    // DttWaMuVvTiduZRnguLF7jNxTgiMBZ1hyAumKUiL2KRL
    [0xbf, 0x97, 0x1b, 0x59, 0x10, 0x8b, 0x5b, 0x85, 0xa0, 0x4f, 0xb0, 0x93, 0xf1, 0xe2, 0x1b, 0x4e, 0x3f, 0xd4, 0xc4, 0xc8, 0xf4, 0x87, 0xdd, 0x09, 0xb9, 0x57, 0x52, 0x76, 0x9f, 0x0d, 0xd8, 0xc3],
    // 3AVi9Tg9Uo68tJfuvoKvqKNWKkC5wPdSSdeBnizKZ6jT
    [0x20, 0x26, 0x10, 0x1e, 0xc2, 0x03, 0x28, 0x96, 0x4a, 0x32, 0xab, 0xab, 0x13, 0x6c, 0x54, 0x05, 0xb9, 0x1f, 0x3a, 0xe3, 0x8e, 0xe4, 0xf6, 0x4c, 0xb6, 0xbd, 0xe8, 0x79, 0xb8, 0x68, 0x38, 0xd2],
];

// Verified router / aggregator program IDs for `router_flags: u16` bitmask.
// Bit 0: Jupiter v6      (JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4)
// Bit 1: Raydium Route   (routeUGWgWzqBWFcrCfv8tritsqukccJPu3q5GPP3xS)
// Bit 2: Photon          (BSfD6SHZigAfDWSjzD5Q41jw8LmKwtmjskPH9XW1mrRW)
// Bit 3: OKX DEX v1      (6m2CDdhRgxpH4WjvdzxAYbGxwdGUz5MziiL5jek2kBma)
// Bit 4: OKX DEX v2      (proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u)
// Bits 5..15: spare / reserved for future verified routers.
const ROUTER_JUP_V6: [u8; 32] = [0x04, 0x79, 0xd5, 0x5b, 0xf2, 0x31, 0xc0, 0x6e, 0xee, 0x74, 0xc5, 0x6e, 0xce, 0x68, 0x15, 0x07, 0xfd, 0xb1, 0xb2, 0xde, 0xa3, 0xf4, 0x8e, 0x51, 0x02, 0xb1, 0xcd, 0xa2, 0x56, 0xbc, 0x13, 0x8f];
const ROUTER_RAYDIUM: [u8; 32] = [0x0c, 0xc2, 0x80, 0xcb, 0x6b, 0xe3, 0x19, 0x2c, 0x50, 0x38, 0x38, 0x01, 0xcf, 0x44, 0x30, 0x18, 0x0f, 0x9e, 0x3f, 0x86, 0x63, 0x22, 0x3a, 0xc8, 0x01, 0x06, 0x97, 0x10, 0xdb, 0xf7, 0xd5, 0x07];
const ROUTER_PHOTON: [u8; 32] = [0x9b, 0x27, 0x97, 0x8c, 0xdd, 0x87, 0x3d, 0xbe, 0xd9, 0x5b, 0x76, 0x34, 0x1f, 0xe6, 0x9e, 0xb1, 0x0c, 0x53, 0x7d, 0xfc, 0x06, 0x6b, 0xf6, 0xf8, 0x58, 0x43, 0xb4, 0x74, 0xd4, 0x17, 0x32, 0xf1];
const ROUTER_OKX_V1: [u8; 32] = [0x55, 0x91, 0x56, 0xf1, 0xa2, 0x5c, 0x6d, 0x13, 0x4f, 0x2a, 0xf7, 0xe6, 0x0a, 0x9a, 0x0d, 0x34, 0x7e, 0xc7, 0x91, 0x56, 0x63, 0x64, 0x62, 0xd5, 0xd1, 0xad, 0x26, 0xf1, 0x35, 0x34, 0x8f, 0x69];
const ROUTER_OKX_V2: [u8; 32] = [0x0c, 0x42, 0x9b, 0xd7, 0xc1, 0x8f, 0x50, 0xf8, 0x15, 0x6d, 0x9a, 0xfc, 0x1c, 0xdd, 0xe7, 0x2d, 0xf6, 0x68, 0xd9, 0xab, 0x3b, 0xec, 0xaf, 0x6b, 0x57, 0x0d, 0x57, 0x66, 0x64, 0x5a, 0xd9, 0xc8];

#[inline]
pub fn is_jito_tip_account(pk: &[u8]) -> bool {
    if pk.len() != 32 {
        return false;
    }
    JITO_TIP_ACCOUNTS.iter().any(|t| t == pk)
}

#[inline]
pub fn compute_router_flags(all_keys: &[&[u8]]) -> u16 {
    let mut flags = 0u16;
    for k in all_keys {
        if k.len() != 32 {
            continue;
        }
        if *k == ROUTER_JUP_V6 {
            flags |= 1 << 0;
        } else if *k == ROUTER_RAYDIUM {
            flags |= 1 << 1;
        } else if *k == ROUTER_PHOTON {
            flags |= 1 << 2;
        } else if *k == ROUTER_OKX_V1 {
            flags |= 1 << 3;
        } else if *k == ROUTER_OKX_V2 {
            flags |= 1 << 4;
        }
    }
    flags
}

/// Returns lamports if this SystemProgram instruction transfers native SOL to one of the 8 canonical Jito tip accounts.
#[inline]
pub fn jito_tip_lamports(accs: &[u8], data: &[u8], all_keys: &[&[u8]]) -> u64 {
    if data.len() < 12 {
        return 0;
    }
    let disc = rd_u32(data, 0);
    let (to_i, lamports) = match disc {
        2 => {
            if accs.len() < 2 {
                return 0;
            }
            (accs[1] as usize, rd_u64(data, 4))
        }
        11 => {
            if accs.len() < 3 {
                return 0;
            }
            (accs[2] as usize, rd_u64(data, 4))
        }
        _ => return 0,
    };
    if let Some(to_pk) = all_keys.get(to_i) {
        if is_jito_tip_account(to_pk) {
            return lamports;
        }
    }
    0
}

pub const RAYDIUM_V4: [u8; 32] = [
    0x4b, 0xd9, 0x49, 0xc4, 0x36, 0x02, 0xc3, 0x3f, 0x20, 0x77, 0x90, 0xed, 0x16, 0xa3, 0x52, 0x4c,
    0xa1, 0xb9, 0x97, 0x5c, 0xf1, 0x21, 0xa2, 0xa9, 0x0c, 0xff, 0xec, 0x7d, 0xf8, 0xb6, 0x8a, 0xcd,
];
pub const RAYDIUM_CPMM: [u8; 32] = [
    0xa9, 0x2a, 0x5a, 0x8b, 0x4f, 0x29, 0x59, 0x52, 0x84, 0x25, 0x50, 0xaa, 0x93, 0xfd, 0x5b, 0x95,
    0xb5, 0xac, 0xe6, 0xa8, 0xeb, 0x92, 0x0c, 0x93, 0x94, 0x2e, 0x43, 0x69, 0x0c, 0x20, 0xec, 0x73,
];
pub const RAYDIUM_CLMM: [u8; 32] = [
    0xa5, 0xd5, 0xca, 0x9e, 0x04, 0xcf, 0x5d, 0xb5, 0x90, 0xb7, 0x14, 0xba, 0x2f, 0xe3, 0x2c, 0xb1,
    0x59, 0x13, 0x3f, 0xc1, 0xc1, 0x92, 0xb7, 0x22, 0x57, 0xfd, 0x07, 0xd3, 0x9c, 0xb0, 0x40, 0x1e,
];
pub const ORCA_WHIRLPOOL: [u8; 32] = [
    0x0e, 0x03, 0x68, 0x5f, 0x8e, 0x90, 0x90, 0x53, 0xe4, 0x58, 0x12, 0x1c, 0x66, 0xf5, 0xa7, 0x6a,
    0xed, 0xc7, 0x70, 0x6a, 0xa1, 0x1c, 0x82, 0xf8, 0xaa, 0x95, 0x2a, 0x8f, 0x2b, 0x78, 0x79, 0xa9,
];
pub const METEORA_DLMM: [u8; 32] = [
    0x04, 0xe9, 0xe1, 0x2f, 0xbc, 0x84, 0xe8, 0x26, 0xc9, 0x32, 0xcc, 0xe9, 0xe2, 0x64, 0x0c, 0xce,
    0x15, 0x59, 0x0c, 0x1c, 0x62, 0x73, 0xb0, 0x92, 0x57, 0x08, 0xba, 0x3b, 0x85, 0x20, 0xb0, 0xbc,
];
pub const PUMPSWAP: [u8; 32] = [
    0x0c, 0x14, 0xde, 0xfc, 0x82, 0x5e, 0xc6, 0x76, 0x94, 0x25, 0x08, 0x18, 0xbb, 0x65, 0x40, 0x65,
    0xf4, 0x29, 0x8d, 0x31, 0x56, 0xd5, 0x71, 0xb4, 0xd4, 0xf8, 0x09, 0x0c, 0x18, 0xe9, 0xa8, 0x63,
];
pub const PUMPFUN: [u8; 32] = [
    0x01, 0x56, 0xe0, 0xf6, 0x93, 0x66, 0x5a, 0xcf, 0x44, 0xdb, 0x15, 0x68, 0xbf, 0x17, 0x5b, 0xaa,
    0x51, 0x89, 0xcb, 0x97, 0xf5, 0xd2, 0xff, 0x3b, 0x65, 0x5d, 0x2b, 0xb6, 0xfd, 0x6d, 0x18, 0xb0,
];
// Raydium LaunchLab / Bonk.fun (LanMV9sAd7wArD4vJFi2qDdfnVhFxYSUg6eADduJ3uj)
pub const RAYDIUM_LAUNCHLAB: [u8; 32] = [
    0x05, 0x04, 0x3b, 0x95, 0x4d, 0xca, 0x26, 0xe1, 0xef, 0x91, 0xb5, 0x2c, 0x4f, 0x8f, 0x89, 0xaf,
    0x8a, 0x6f, 0x5a, 0xc8, 0xc6, 0x21, 0x56, 0xf1, 0x71, 0xcf, 0x0f, 0x21, 0xac, 0x51, 0xc9, 0x22,
];
const DISC_LL_INITIALIZE: [u8; 8] = [0xaf, 0xaf, 0x6d, 0x1f, 0x0d, 0x98, 0x9b, 0xed];
const DISC_LL_INITIALIZE_V2: [u8; 8] = [0x43, 0x99, 0xaf, 0x27, 0xda, 0x10, 0x26, 0x20];
const DISC_LL_INITIALIZE_T22: [u8; 8] = [0x25, 0xbe, 0x7e, 0xde, 0x2c, 0x9a, 0xab, 0x11];
const DISC_LL_BUY_EXACT_IN: [u8; 8] = [0xfa, 0xea, 0x0d, 0x7b, 0xd5, 0x9c, 0x13, 0xec];
const DISC_LL_BUY_EXACT_OUT: [u8; 8] = [0x18, 0xd3, 0x74, 0x28, 0x69, 0x03, 0x99, 0x38];
const DISC_LL_SELL_EXACT_IN: [u8; 8] = [0x95, 0x27, 0xde, 0x9b, 0xd3, 0x7c, 0x98, 0x1a];
const DISC_LL_SELL_EXACT_OUT: [u8; 8] = [0x5f, 0xc8, 0x47, 0x22, 0x08, 0x09, 0x0b, 0xa6];
pub const WSOL_MINT_BYTES: [u8; 32] = [
    0x06, 0x9b, 0x88, 0x57, 0xfe, 0xab, 0x81, 0x84, 0xfb, 0x68, 0x7f, 0x63, 0x46, 0x18, 0xc0, 0x35,
    0xda, 0xc4, 0x39, 0xdc, 0x1a, 0xeb, 0x3b, 0x55, 0x98, 0xa0, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x01,
];
pub const WSOL_MINT_STR: &str = "So11111111111111111111111111111111111111112";
pub const TOKEN_2022_PROGRAM_STR: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
pub const TOKEN_PROGRAM_BYTES: [u8; 32] = [
    0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac,
    0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
];
pub const TOKEN_2022_PROGRAM_BYTES: [u8; 32] = [
    0x06, 0xdd, 0xf6, 0xe1, 0xee, 0x75, 0x8f, 0xde, 0x18, 0x42, 0x5d, 0xbc, 0xe4, 0x6c, 0xcd, 0xda,
    0xb6, 0x1a, 0xfc, 0x4d, 0x83, 0xb9, 0x0d, 0x27, 0xfe, 0xbd, 0xf9, 0x28, 0xd8, 0xa1, 0x8b, 0xfc,
];
pub const USDC_MINT_BYTES: [u8; 32] = [
    0xc6, 0xfa, 0x7a, 0xf3, 0xbe, 0xdb, 0xad, 0x3a, 0x3d, 0x65, 0xf3, 0x6a, 0xab, 0xc9, 0x74, 0x31,
    0xb1, 0xbb, 0xe4, 0xc2, 0xd2, 0xf6, 0xe0, 0xe4, 0x7c, 0xa6, 0x02, 0x03, 0x45, 0x2f, 0x5d, 0x61,
];
pub const USDT_MINT_BYTES: [u8; 32] = [
    0xce, 0x01, 0x0e, 0x60, 0xaf, 0xed, 0xb2, 0x27, 0x17, 0xbd, 0x63, 0x19, 0x2f, 0x54, 0x14, 0x5a,
    0x3f, 0x96, 0x5a, 0x33, 0xbb, 0x82, 0xd2, 0xc7, 0x02, 0x9e, 0xb2, 0xce, 0x1e, 0x20, 0x82, 0x64,
];
pub const USDC_MINT_STR: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
pub const USDT_MINT_STR: &str = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";


// Anchor swap instruction discriminators (sha256("global:<name>")[:8])
const DISC_IX_BUY: [u8; 8] = [102, 6, 61, 18, 1, 218, 235, 234];
const DISC_IX_SELL: [u8; 8] = [51, 230, 133, 164, 1, 127, 131, 173];
const DISC_IX_BUY_EXACT_QUOTE_IN: [u8; 8] = [198, 46, 21, 82, 180, 217, 232, 112];
// PumpSwap Oct 2026 v2 & Pump.fun v3 / exact-sol discriminators (sha256("global:<name>")[:8])
const DISC_IX_BUY_V2: [u8; 8] = [0xb8, 0x17, 0xee, 0x61, 0x67, 0xc5, 0xd3, 0x3d];
const DISC_IX_SELL_V2: [u8; 8] = [0x5d, 0xf6, 0x82, 0x3c, 0xe7, 0xe9, 0x40, 0xb2];
const DISC_IX_BUY_EXACT_QUOTE_IN_V2: [u8; 8] = [0xc2, 0xab, 0x1c, 0x46, 0x68, 0x4d, 0x5b, 0x2f];
#[allow(dead_code)]
const DISC_IX_MULTI_HOP_SWAP: [u8; 8] = [0x2b, 0x64, 0x49, 0x13, 0xe9, 0xf6, 0x6f, 0x94];
#[allow(dead_code)]
const DISC_IX_BUY_V3: [u8; 8] = [0x07, 0x05, 0x1d, 0xc4, 0xf5, 0x17, 0x65, 0x50];
#[allow(dead_code)]
const DISC_IX_SELL_V3: [u8; 8] = [0x1c, 0x92, 0xde, 0x77, 0x26, 0xc4, 0x69, 0xd5];
#[allow(dead_code)]
const DISC_IX_BUY_EXACT_QUOTE_IN_V3: [u8; 8] = [0xe1, 0xf7, 0x50, 0x1e, 0xd5, 0xb3, 0x84, 0x88];
#[allow(dead_code)]
const DISC_IX_BUY_EXACT_SOL_IN: [u8; 8] = [0x38, 0xfc, 0x74, 0x08, 0x9e, 0xdf, 0xcd, 0x5f];
#[allow(dead_code)]
const DISC_MIGRATE: [u8; 8] = [0x9b, 0xea, 0xe7, 0x92, 0xec, 0x9e, 0xa2, 0x1e];
#[allow(dead_code)]
const DISC_MIGRATE_V2: [u8; 8] = [0xbb, 0xcb, 0x12, 0x1f, 0xce, 0xed, 0xfe, 0x29];
const DISC_IX_SWAP: [u8; 8] = [248, 198, 158, 145, 225, 117, 135, 200];
const DISC_IX_SWAP_V2: [u8; 8] = [43, 4, 237, 11, 26, 201, 30, 98];
const DISC_IX_SWAP2: [u8; 8] = [65, 75, 63, 76, 235, 91, 91, 136];
const DISC_IX_SWAP_EXACT_OUT: [u8; 8] = [250, 73, 101, 33, 38, 207, 75, 184];
const DISC_IX_SWAP_EXACT_OUT2: [u8; 8] = [43, 215, 247, 132, 137, 60, 243, 81];
const DISC_IX_SWAP_IMPACT: [u8; 8] = [56, 173, 230, 208, 173, 228, 156, 205];
const DISC_IX_SWAP_IMPACT2: [u8; 8] = [74, 98, 192, 214, 177, 51, 75, 51];

// Anchor event discriminators
pub const ANCHOR_EVENT_IX_TAG: [u8; 8] = [0xe4, 0x45, 0xa5, 0x2e, 0x51, 0xcb, 0x9a, 0x1d];
pub const DISC_METEORA_SWAP: [u8; 8] = [0x51, 0x6c, 0xe3, 0xbe, 0xcd, 0xd0, 0x0a, 0xc4];
pub const DISC_PUMPFUN_TRADE: [u8; 8] = [0xbd, 0xdb, 0x7f, 0xd3, 0x4e, 0xe6, 0x61, 0xee];
pub const DISC_PUMPSWAP_BUY: [u8; 8] = [0x67, 0xf4, 0x52, 0x1f, 0x2c, 0xf5, 0x77, 0x77];
pub const DISC_PUMPSWAP_SELL: [u8; 8] = [0x3e, 0x2f, 0x37, 0x0a, 0xa5, 0x03, 0xdc, 0x2a];
pub const DISC_SWAP_EVENT: [u8; 8] = [0x40, 0xc6, 0xcd, 0xe8, 0x26, 0x08, 0x71, 0xe2];
pub const DISC_ORCA_TRADED: [u8; 8] = [0xe1, 0xca, 0x49, 0xaf, 0x93, 0x2b, 0xa0, 0x96];

// Pool create instruction discriminators (sha256("global:<name>")[:8])
const DISC_CREATE: [u8; 8] = [0x18, 0x1e, 0xc8, 0x28, 0x05, 0x1c, 0x07, 0x77];
const DISC_CREATE_V2: [u8; 8] = [0xd6, 0x90, 0x4c, 0xec, 0x5f, 0x8b, 0x31, 0xb4];
const DISC_CREATE_POOL: [u8; 8] = [0xe9, 0x92, 0xd1, 0x8e, 0xcf, 0x68, 0x40, 0xbc];
const DISC_CPMM_INIT: [u8; 8] = [0xaf, 0xaf, 0x6d, 0x1f, 0x0d, 0x98, 0x9b, 0xed];
const DISC_CPMM_INIT_PERM: [u8; 8] = [0x3f, 0x37, 0xfe, 0x41, 0x31, 0xb2, 0x59, 0x79];
const DISC_ORCA_INIT: [u8; 8] = [0x5f, 0xb4, 0x0a, 0xac, 0x54, 0xae, 0xe8, 0x28];
const DISC_ORCA_INIT_V2: [u8; 8] = [0xcf, 0x2d, 0x57, 0xf2, 0x1b, 0x3f, 0xcc, 0x43];
const DISC_MET_INIT_LB: [u8; 8] = [0x2d, 0x9a, 0xed, 0xd2, 0xdd, 0x0f, 0xa6, 0x5c];
const DISC_MET_INIT_LB2: [u8; 8] = [0x49, 0x3b, 0x24, 0x78, 0xed, 0x53, 0x6c, 0xc6];
const DISC_MET_INIT_CUST: [u8; 8] = [0x2e, 0x27, 0x29, 0x87, 0x6f, 0xb7, 0xc8, 0x40];
const DISC_MET_INIT_CUST2: [u8; 8] = [0xf3, 0x49, 0x81, 0x7e, 0x33, 0x13, 0xf1, 0x6b];
const DISC_MET_INIT_PERM: [u8; 8] = [0x6c, 0x66, 0xd5, 0x55, 0xfb, 0x03, 0x35, 0x15];

const Q64_SCALE: f64 = 18_446_744_073_709_551_616.0; // 2^64

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dex {
    RaydiumV4,
    RaydiumCpmm,
    RaydiumClmm,
    OrcaWhirlpool,
    MeteoraDlmm,
    PumpSwap,
    PumpFun,
    RaydiumLaunchLab,
}

impl Dex {
    pub const ALL: [Dex; 8] = [
        Dex::MeteoraDlmm,
        Dex::OrcaWhirlpool,
        Dex::PumpFun,
        Dex::PumpSwap,
        Dex::RaydiumClmm,
        Dex::RaydiumCpmm,
        Dex::RaydiumV4,
        Dex::RaydiumLaunchLab,
    ];

    pub fn id(self) -> u8 {
        match self {
            Dex::RaydiumV4 => 0,
            Dex::RaydiumCpmm => 1,
            Dex::RaydiumClmm => 2,
            Dex::OrcaWhirlpool => 3,
            Dex::MeteoraDlmm => 4,
            Dex::PumpSwap => 5,
            Dex::PumpFun => 6,
            Dex::RaydiumLaunchLab => 7,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Dex::RaydiumV4 => "raydium_v4",
            Dex::RaydiumCpmm => "raydium_cpmm",
            Dex::RaydiumClmm => "raydium_clmm",
            Dex::OrcaWhirlpool => "orca_whirlpool",
            Dex::MeteoraDlmm => "meteora_dlmm",
            Dex::PumpSwap => "pumpswap",
            Dex::PumpFun => "pumpfun",
            Dex::RaydiumLaunchLab => "raydium_launchlab",
        }
    }

    pub fn from_bytes(pk: &[u8]) -> Option<Self> {
        if pk.len() != 32 {
            return None;
        }
        if pk == RAYDIUM_V4 {
            Some(Dex::RaydiumV4)
        } else if pk == RAYDIUM_CPMM {
            Some(Dex::RaydiumCpmm)
        } else if pk == RAYDIUM_CLMM {
            Some(Dex::RaydiumClmm)
        } else if pk == ORCA_WHIRLPOOL {
            Some(Dex::OrcaWhirlpool)
        } else if pk == METEORA_DLMM {
            Some(Dex::MeteoraDlmm)
        } else if pk == PUMPSWAP {
            Some(Dex::PumpSwap)
        } else if pk == PUMPFUN {
            Some(Dex::PumpFun)
        } else if pk == RAYDIUM_LAUNCHLAB {
            Some(Dex::RaydiumLaunchLab)
        } else {
            None
        }
    }

    pub fn from_prog_str(s: &str) -> Option<Self> {
        match s {
            "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8" => Some(Dex::RaydiumV4),
            "CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C" => Some(Dex::RaydiumCpmm),
            "CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK" => Some(Dex::RaydiumClmm),
            "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc" => Some(Dex::OrcaWhirlpool),
            "LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo" => Some(Dex::MeteoraDlmm),
            "pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA" => Some(Dex::PumpSwap),
            "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P" => Some(Dex::PumpFun),
            "LanMV9sAd7wArD4vJFi2qDdfnVhFxYSUg6eADduJ3uj" => Some(Dex::RaydiumLaunchLab),
            _ => None,
        }
    }

    pub fn bit(self) -> u8 {
        match self {
            Dex::RaydiumV4 => 1 << 0,
            Dex::RaydiumCpmm => 1 << 1,
            Dex::RaydiumClmm => 1 << 2,
            Dex::OrcaWhirlpool => 1 << 3,
            Dex::MeteoraDlmm => 1 << 4,
            Dex::PumpSwap => 1 << 5,
            Dex::PumpFun => 1 << 6,
            Dex::RaydiumLaunchLab => 1 << 7,
        }
    }
}

#[inline]
pub fn b58(bytes: &[u8]) -> String {
    bs58::encode(bytes).into_string()
}

#[inline]
pub fn b58_to_32(s: &str) -> Option<[u8; 32]> {
    if s.is_empty() {
        return None;
    }
    let mut out = [0u8; 32];
    let n = bs58::decode(s).onto(&mut out).ok()?;
    if n == 32 {
        Some(out)
    } else {
        None
    }
}

#[inline]
pub fn slice_to_32(b: &[u8]) -> Option<[u8; 32]> {
    if b.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Some(out)
    } else {
        None
    }
}

#[inline]
pub fn orientation_id(s: &str) -> u8 {
    match s {
        "Standard_WSOL" => 1,
        "Reversed_WSOL" => 2,
        "Non_WSOL" => 3,
        _ => 0,
    }
}

#[inline]
pub fn ix_kind_id(s: &str) -> u8 {
    match s {
        "transfer" => 0,
        "create_account" => 1,
        "create_account_with_seed" => 2,
        "transfer_with_seed" => 3,
        _ => 0,
    }
}

/// Fast byte-substring search for any of the 8 DEX pubkeys or SystemProgram.
#[inline]
pub fn contains_subslice(hay: &[u8], needle: &[u8; 32]) -> bool {
    if hay.len() < 32 {
        return false;
    }
    let first = needle[0];
    let limit = hay.len() - 32;
    let mut i = 0;
    while i <= limit {
        if hay[i] == first && &hay[i..i + 32] == needle {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
pub fn quick_scan_dex_mask(hay: &[u8]) -> u8 {
    let mut mask = 0u8;
    if hay.len() < 32 {
        return 0;
    }
    // Check 32-byte windows? Just check each program ID — hay is small (~1-3 KB).
    if contains_subslice(hay, &PUMPSWAP) {
        mask |= Dex::PumpSwap.bit();
    }
    if contains_subslice(hay, &PUMPFUN) {
        mask |= Dex::PumpFun.bit();
    }
    if contains_subslice(hay, &RAYDIUM_CLMM) {
        mask |= Dex::RaydiumClmm.bit();
    }
    if contains_subslice(hay, &ORCA_WHIRLPOOL) {
        mask |= Dex::OrcaWhirlpool.bit();
    }
    if contains_subslice(hay, &METEORA_DLMM) {
        mask |= Dex::MeteoraDlmm.bit();
    }
    if contains_subslice(hay, &RAYDIUM_V4) {
        mask |= Dex::RaydiumV4.bit();
    }
    if contains_subslice(hay, &RAYDIUM_CPMM) {
        mask |= Dex::RaydiumCpmm.bit();
    }
    if contains_subslice(hay, &RAYDIUM_LAUNCHLAB) {
        mask |= Dex::RaydiumLaunchLab.bit();
    }
    mask
}

// ---------------------------------------------------------------------------
// Varint & CARv1 stream readers
// ---------------------------------------------------------------------------

#[inline]
pub fn read_varint_buf(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() || shift >= 64 {
            return None;
        }
        let b = buf[*pos];
        *pos += 1;
        if shift == 63 && (b & 0xfe) != 0 {
            return None;
        }
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

pub fn read_varint_stream<R: Read + ?Sized>(r: &mut R) -> io::Result<Option<(u64, u64)>> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let mut nread = 0u64;
    let mut byte = [0u8; 1];
    loop {
        match r.read(&mut byte)? {
            0 => {
                if nread > 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated varint at EOF",
                    ));
                }
                return Ok(None);
            }
            _ => {
                nread += 1;
                let b = byte[0];
                if shift >= 64 || (shift == 63 && (b & 0xfe) != 0) {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "varint overflow"));
                }
                val |= ((b & 0x7f) as u64) << shift;
                if b & 0x80 == 0 {
                    return Ok(Some((val, nread)));
                }
                shift += 7;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal DAG-CBOR decoder (zero-copy byte slices)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum Cbor<'a> {
    Uint(u64),
    NegInt(i128),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Cbor<'a>>),
    Map(Vec<(Cbor<'a>, Cbor<'a>)>),
    Bool(bool),
    Null,
}

impl<'a> Cbor<'a> {
    #[inline]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Cbor::Uint(v) => Some(*v),
            _ => None,
        }
    }
    #[inline]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Cbor::Uint(v) => i64::try_from(*v).ok(),
            Cbor::NegInt(v) => i64::try_from(*v).ok(),
            _ => None,
        }
    }
    #[inline]
    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match self {
            Cbor::Bytes(b) => Some(*b),
            _ => None,
        }
    }
    #[inline]
    pub fn as_array(&self) -> Option<&[Cbor<'a>]> {
        match self {
            Cbor::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }
    #[inline]
    pub fn is_truthy(&self) -> bool {
        match self {
            Cbor::Null => false,
            Cbor::Bool(b) => *b,
            Cbor::Bytes(b) => !b.is_empty(),
            Cbor::Array(a) => !a.is_empty(),
            Cbor::Map(m) => !m.is_empty(),
            Cbor::Uint(v) => *v != 0,
            Cbor::NegInt(_) => true,
            Cbor::Text(s) => !s.is_empty(),
        }
    }
}

pub fn decode_cbor<'a>(buf: &'a [u8], pos: &mut usize) -> Option<Cbor<'a>> {
    decode_cbor_depth(buf, pos, 0)
}

fn decode_cbor_depth<'a>(buf: &'a [u8], pos: &mut usize, depth: usize) -> Option<Cbor<'a>> {
    if depth > MAX_CBOR_DEPTH || *pos >= buf.len() {
        return None;
    }
    let b = buf[*pos];
    *pos = pos.checked_add(1)?;
    let major = b >> 5;
    let ai = b & 0x1f;
    let val: u64 = if ai < 24 {
        ai as u64
    } else if ai == 24 {
        if *pos >= buf.len() {
            return None;
        }
        let v = buf[*pos] as u64;
        *pos = pos.checked_add(1)?;
        v
    } else if ai == 25 {
        let end = pos.checked_add(2)?;
        if end > buf.len() {
            return None;
        }
        let v = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]) as u64;
        *pos = end;
        v
    } else if ai == 26 {
        let end = pos.checked_add(4)?;
        if end > buf.len() {
            return None;
        }
        let v = u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]) as u64;
        *pos = end;
        v
    } else if ai == 27 {
        let end = pos.checked_add(8)?;
        if end > buf.len() {
            return None;
        }
        let v = u64::from_be_bytes(buf[*pos..end].try_into().ok()?);
        *pos = end;
        v
    } else {
        // Reject indefinite-length (ai == 31) and reserved values (28..=30)
        return None;
    };

    match major {
        0 => Some(Cbor::Uint(val)),
        1 => Some(Cbor::NegInt(-1 - (val as i128))),
        2 => {
            let len = usize::try_from(val).ok()?;
            let end = pos.checked_add(len)?;
            if end > buf.len() {
                return None;
            }
            let s = &buf[*pos..end];
            *pos = end;
            Some(Cbor::Bytes(s))
        }
        3 => {
            let len = usize::try_from(val).ok()?;
            let end = pos.checked_add(len)?;
            if end > buf.len() {
                return None;
            }
            let s = std::str::from_utf8(&buf[*pos..end]).unwrap_or("");
            *pos = end;
            Some(Cbor::Text(s))
        }
        4 => {
            let len = usize::try_from(val).ok()?;
            if len > buf.len().saturating_sub(*pos) {
                return None;
            }
            let mut arr = Vec::with_capacity(len.min(64));
            for _ in 0..len {
                arr.push(decode_cbor_depth(buf, pos, depth + 1)?);
            }
            Some(Cbor::Array(arr))
        }
        5 => {
            let len = usize::try_from(val).ok()?;
            if len.saturating_mul(2) > buf.len().saturating_sub(*pos) {
                return None;
            }
            let mut m = Vec::with_capacity(len.min(32));
            for _ in 0..len {
                let k = decode_cbor_depth(buf, pos, depth + 1)?;
                let v = decode_cbor_depth(buf, pos, depth + 1)?;
                m.push((k, v));
            }
            Some(Cbor::Map(m))
        }
        6 => decode_cbor_depth(buf, pos, depth + 1), // unwrap tag
        7 => match ai {
            20 => Some(Cbor::Bool(false)),
            21 => Some(Cbor::Bool(true)),
            _ => Some(Cbor::Null),
        },
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Transaction wire decoder (legacy, v0, and 0x81 SIMD-0385 v1)
// ---------------------------------------------------------------------------

pub struct ParsedIx<'a> {
    pub pid_idx: usize,
    pub accs: &'a [u8],
    pub data: &'a [u8],
}

pub struct ParsedTx<'a> {
    pub sig0: &'a [u8],
    pub num_req_sig: u8,
    pub keys: Vec<&'a [u8]>,
    pub ixs: Vec<ParsedIx<'a>>,
    pub tx_ver: u8, // 0=legacy, 1=v0, 2=v1 (SIMD-0385)
}

pub fn parse_tx_wire<'a>(raw: &'a [u8]) -> Option<ParsedTx<'a>> {
    if raw.is_empty() {
        return None;
    }
    // SIMD-0385 Transaction v1 (0x81)
    if raw[0] == 0x81 {
        if raw.len() < 42 {
            return None;
        }
        let num_req_sig = raw[1];
        let cfg_mask = u32::from_le_bytes(raw[4..8].try_into().ok()?);
        let n_ix = raw[40] as usize;
        let n_acc = raw[41] as usize;
        if n_acc > MAX_TX_KEYS || n_ix > MAX_TX_IXS {
            return None;
        }
        let mut pos = 42usize;
        let keys_bytes = 32usize.checked_mul(n_acc)?;
        let keys_end = pos.checked_add(keys_bytes)?;
        if keys_end > raw.len() {
            return None;
        }
        let mut keys = Vec::with_capacity(n_acc);
        for i in 0..n_acc {
            let k_start = pos + 32 * i;
            keys.push(&raw[k_start..k_start + 32]);
        }
        pos = keys_end;
        // SIMD-0385 config values: each set bit in cfg_mask occupies 4 bytes.
        let cfg_bytes = (cfg_mask.count_ones() as usize).checked_mul(4)?;
        pos = pos.checked_add(cfg_bytes)?;
        let hdr_bytes = 4usize.checked_mul(n_ix)?;
        let hdr_end = pos.checked_add(hdr_bytes)?;
        if hdr_end > raw.len() {
            return None;
        }
        let mut hdrs = Vec::with_capacity(n_ix);
        for i in 0..n_ix {
            let p = pos + 4 * i;
            let pid_idx = raw[p] as usize;
            let ix_na = raw[p + 1] as usize;
            let ix_dl = u16::from_le_bytes([raw[p + 2], raw[p + 3]]) as usize;
            hdrs.push((pid_idx, ix_na, ix_dl));
        }
        pos = hdr_end;
        let mut ixs = Vec::with_capacity(n_ix);
        for (pid_idx, ix_na, ix_dl) in hdrs {
            let accs_end = pos.checked_add(ix_na)?;
            let data_end = accs_end.checked_add(ix_dl)?;
            if data_end > raw.len() {
                return None;
            }
            let accs = &raw[pos..accs_end];
            let data = &raw[accs_end..data_end];
            pos = data_end;
            ixs.push(ParsedIx { pid_idx, accs, data });
        }
        let sig_bytes = 64usize.checked_mul(num_req_sig as usize)?;
        if pos.checked_add(sig_bytes)? != raw.len() {
            return None;
        }
        let sig0 = if num_req_sig > 0 {
            &raw[pos..pos + 64]
        } else {
            &[]
        };
        return Some(ParsedTx {
            sig0,
            num_req_sig,
            keys,
            ixs,
            tx_ver: 2,
        });
    }

    // Legacy / v0 transaction
    let mut pos = 0usize;
    let n_sigs = usize::try_from(read_varint_buf(raw, &mut pos)?).ok()?;
    let sig_end = pos.checked_add(64usize.checked_mul(n_sigs)?)?;
    if sig_end > raw.len() {
        return None;
    }
    let sig0 = if n_sigs > 0 { &raw[pos..pos + 64] } else { &[] };
    pos = sig_end;
    if pos >= raw.len() {
        return None;
    }
    let mut tx_ver = 0u8;
    if raw[pos] == 0x80 {
        tx_ver = 1;
        pos = pos.checked_add(1)?; // v0 version prefix byte
    }
    let hdr_end = pos.checked_add(3)?;
    if hdr_end > raw.len() {
        return None;
    }
    let num_req_sig = raw[pos];
    pos = hdr_end;
    let n_keys = usize::try_from(read_varint_buf(raw, &mut pos)?).ok()?;
    if n_keys > MAX_TX_KEYS {
        return None;
    }
    let keys_bytes = 32usize.checked_mul(n_keys)?;
    let keys_and_bh_end = pos.checked_add(keys_bytes)?.checked_add(32)?;
    if keys_and_bh_end > raw.len() {
        return None;
    }
    let mut keys = Vec::with_capacity(n_keys);
    for i in 0..n_keys {
        let k_start = pos + 32 * i;
        keys.push(&raw[k_start..k_start + 32]);
    }
    pos = keys_and_bh_end; // keys + recent_blockhash
    let n_ix = usize::try_from(read_varint_buf(raw, &mut pos)?).ok()?;
    if n_ix > MAX_TX_IXS {
        return None;
    }
    let mut ixs = Vec::with_capacity(n_ix);
    for _ in 0..n_ix {
        if pos >= raw.len() {
            return None;
        }
        let pid_idx = raw[pos] as usize;
        pos = pos.checked_add(1)?;
        let n_acc = usize::try_from(read_varint_buf(raw, &mut pos)?).ok()?;
        let accs_end = pos.checked_add(n_acc)?;
        if accs_end > raw.len() {
            return None;
        }
        let accs = &raw[pos..accs_end];
        pos = accs_end;
        let dlen = usize::try_from(read_varint_buf(raw, &mut pos)?).ok()?;
        let data_end = pos.checked_add(dlen)?;
        if data_end > raw.len() {
            return None;
        }
        let data = &raw[pos..data_end];
        pos = data_end;
        ixs.push(ParsedIx { pid_idx, accs, data });
    }
    Some(ParsedTx {
        sig0,
        num_req_sig,
        keys,
        ixs,
        tx_ver,
    })
}

// ---------------------------------------------------------------------------
// Protobuf TransactionStatusMeta decoder
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct TokenBal<'a> {
    pub account_index: u32,
    pub mint: &'a str,
    pub owner: &'a str,
    pub program_id: &'a str,
    pub decimals: u8,
    pub has_decimals: bool,
    pub ui_amount: f64,
    pub has_ui_amount: bool,
    pub raw_amount: u128,
    pub has_raw_amount: bool,
}

impl<'a> TokenBal<'a> {
    #[inline]
    pub fn is_t22(&self) -> bool {
        self.program_id == TOKEN_2022_PROGRAM_STR
    }

    #[inline]
    pub fn exact_ui(&self) -> Option<f64> {
        if self.has_raw_amount && self.has_decimals {
            let v = (self.raw_amount as f64) / 10f64.powi(self.decimals as i32);
            if v.is_finite() {
                Some(v)
            } else {
                None
            }
        } else if self.has_ui_amount && self.ui_amount.is_finite() {
            Some(self.ui_amount)
        } else {
            None
        }
    }
}

pub struct InnerGroup<'a> {
    pub index: usize,
    pub ixs: Vec<ParsedIx<'a>>,
}

pub struct ParsedMeta<'a> {
    pub failed: bool,
    pub fee: u64,
    pub cu: Option<u64>,
    pub signer_sol_pre: Option<u64>,
    pub signer_sol_post: Option<u64>,
    pub logs: Vec<&'a [u8]>,
    pub pre_token_bals: Vec<TokenBal<'a>>,
    pub post_token_bals: Vec<TokenBal<'a>>,
    pub inner_groups: Vec<InnerGroup<'a>>,
    pub loaded_w: Vec<&'a [u8]>,
    pub loaded_r: Vec<&'a [u8]>,
}

fn parse_ui_token_amount<'a>(buf: &'a [u8], tb: &mut TokenBal<'a>) -> bool {
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(tag) = read_varint_buf(buf, &mut pos) else {
            return false;
        };
        let fn_num = tag >> 3;
        let wt = tag & 7;
        match wt {
            0 => {
                let Some(v) = read_varint_buf(buf, &mut pos) else {
                    return false;
                };
                if fn_num == 2 {
                    tb.decimals = v as u8;
                    tb.has_decimals = true;
                }
            }
            1 => {
                let Some(end) = pos.checked_add(8) else {
                    return false;
                };
                if end > buf.len() {
                    return false;
                }
                if fn_num == 1 {
                    let bits = u64::from_le_bytes(buf[pos..end].try_into().unwrap());
                    tb.ui_amount = f64::from_bits(bits);
                    tb.has_ui_amount = true;
                }
                pos = end;
            }
            2 => {
                let Some(ln) = read_varint_buf(buf, &mut pos) else {
                    return false;
                };
                let Ok(ln) = usize::try_from(ln) else {
                    return false;
                };
                let Some(end) = pos.checked_add(ln) else {
                    return false;
                };
                if end > buf.len() {
                    return false;
                }
                let val = &buf[pos..end];
                pos = end;
                if fn_num == 3 {
                    if let Ok(s) = std::str::from_utf8(val) {
                        if let Ok(v) = s.parse::<u128>() {
                            tb.raw_amount = v;
                            tb.has_raw_amount = true;
                        }
                    }
                }
            }
            5 => {
                let Some(end) = pos.checked_add(4) else {
                    return false;
                };
                if end > buf.len() {
                    return false;
                }
                pos = end;
            }
            _ => return false,
        }
    }
    true
}

fn parse_token_balance<'a>(buf: &'a [u8]) -> Option<TokenBal<'a>> {
    let mut pos = 0usize;
    let mut tb = TokenBal::default();
    while pos < buf.len() {
        let tag = read_varint_buf(buf, &mut pos)?;
        let fn_num = tag >> 3;
        let wt = tag & 7;
        match wt {
            0 => {
                let v = read_varint_buf(buf, &mut pos)?;
                if fn_num == 1 {
                    tb.account_index = v as u32;
                }
            }
            2 => {
                let ln = usize::try_from(read_varint_buf(buf, &mut pos)?).ok()?;
                let end = pos.checked_add(ln)?;
                if end > buf.len() {
                    return None;
                }
                let val = &buf[pos..end];
                pos = end;
                match fn_num {
                    2 => tb.mint = std::str::from_utf8(val).unwrap_or(""),
                    3 => {
                        if !parse_ui_token_amount(val, &mut tb) {
                            return None;
                        }
                    }
                    4 => tb.owner = std::str::from_utf8(val).unwrap_or(""),
                    5 => tb.program_id = std::str::from_utf8(val).unwrap_or(""),
                    _ => {}
                }
            }
            1 => {
                let end = pos.checked_add(8)?;
                if end > buf.len() {
                    return None;
                }
                pos = end;
            }
            5 => {
                let end = pos.checked_add(4)?;
                if end > buf.len() {
                    return None;
                }
                pos = end;
            }
            _ => return None,
        }
    }
    Some(tb)
}

fn parse_inner_group<'a>(buf: &'a [u8]) -> Option<InnerGroup<'a>> {
    let mut pos = 0usize;
    let mut index = 0usize;
    let mut ixs = Vec::new();
    while pos < buf.len() {
        let tag = read_varint_buf(buf, &mut pos)?;
        let fn_num = tag >> 3;
        let wt = tag & 7;
        match wt {
            0 => {
                let v = read_varint_buf(buf, &mut pos)?;
                if fn_num == 1 {
                    index = usize::try_from(v).ok()?;
                }
            }
            2 => {
                let ln = usize::try_from(read_varint_buf(buf, &mut pos)?).ok()?;
                let end = pos.checked_add(ln)?;
                if end > buf.len() {
                    return None;
                }
                let sub = &buf[pos..end];
                pos = end;
                if fn_num == 2 {
                    let mut p2 = 0usize;
                    let mut pid_idx = 0usize;
                    let mut accs: &'a [u8] = &[];
                    let mut data: &'a [u8] = &[];
                    while p2 < sub.len() {
                        let t2 = read_varint_buf(sub, &mut p2)?;
                        let f2 = t2 >> 3;
                        let w2 = t2 & 7;
                        match w2 {
                            0 => {
                                let v2 = read_varint_buf(sub, &mut p2)?;
                                if f2 == 1 {
                                    pid_idx = usize::try_from(v2).ok()?;
                                }
                            }
                            2 => {
                                let l2 = usize::try_from(read_varint_buf(sub, &mut p2)?).ok()?;
                                let e2 = p2.checked_add(l2)?;
                                if e2 > sub.len() {
                                    return None;
                                }
                                let val = &sub[p2..e2];
                                p2 = e2;
                                if f2 == 2 {
                                    accs = val;
                                } else if f2 == 3 {
                                    data = val;
                                }
                            }
                            1 => {
                                let e2 = p2.checked_add(8)?;
                                if e2 > sub.len() {
                                    return None;
                                }
                                p2 = e2;
                            }
                            5 => {
                                let e2 = p2.checked_add(4)?;
                                if e2 > sub.len() {
                                    return None;
                                }
                                p2 = e2;
                            }
                            _ => return None,
                        }
                    }
                    ixs.push(ParsedIx { pid_idx, accs, data });
                }
            }
            1 => {
                let end = pos.checked_add(8)?;
                if end > buf.len() {
                    return None;
                }
                pos = end;
            }
            5 => {
                let end = pos.checked_add(4)?;
                if end > buf.len() {
                    return None;
                }
                pos = end;
            }
            _ => return None,
        }
    }
    Some(InnerGroup { index, ixs })
}

pub fn parse_meta_proto<'a>(buf: &'a [u8]) -> Option<ParsedMeta<'a>> {
    let mut pos = 0usize;
    let mut failed = false;
    let mut fee = 0u64;
    let mut cu = None;
    let mut signer_sol_pre: Option<u64> = None;
    let mut signer_sol_post: Option<u64> = None;
    let mut logs = Vec::new();
    let mut pre_token_bals = Vec::new();
    let mut post_token_bals = Vec::new();
    let mut inner_groups = Vec::new();
    let mut loaded_w = Vec::new();
    let mut loaded_r = Vec::new();

    while pos < buf.len() {
        let tag = read_varint_buf(buf, &mut pos)?;
        let fn_num = tag >> 3;
        let wt = tag & 7;
        match wt {
            0 => {
                let v = read_varint_buf(buf, &mut pos)?;
                match fn_num {
                    2 => fee = v,
                    3 => {
                        if signer_sol_pre.is_none() {
                            signer_sol_pre = Some(v);
                        }
                    }
                    4 => {
                        if signer_sol_post.is_none() {
                            signer_sol_post = Some(v);
                        }
                    }
                    16 => cu = Some(v),
                    _ => {}
                }
            }
            2 => {
                let ln = usize::try_from(read_varint_buf(buf, &mut pos)?).ok()?;
                let end = pos.checked_add(ln)?;
                if end > buf.len() {
                    return None;
                }
                let val = &buf[pos..end];
                pos = end;
                match fn_num {
                    1 => {
                        if ln > 0 {
                            failed = true;
                        }
                    }
                    3 => {
                        // Packed repeated uint64 pre_balances: take index 0 if not yet set.
                        if signer_sol_pre.is_none() && !val.is_empty() {
                            let mut p3 = 0usize;
                            if let Some(v0) = read_varint_buf(val, &mut p3) {
                                signer_sol_pre = Some(v0);
                            }
                        }
                    }
                    4 => {
                        // Packed repeated uint64 post_balances: take index 0 if not yet set.
                        if signer_sol_post.is_none() && !val.is_empty() {
                            let mut p4 = 0usize;
                            if let Some(v0) = read_varint_buf(val, &mut p4) {
                                signer_sol_post = Some(v0);
                            }
                        }
                    }
                    5 => inner_groups.push(parse_inner_group(val)?),
                    6 => logs.push(val),
                    7 => pre_token_bals.push(parse_token_balance(val)?),
                    8 => post_token_bals.push(parse_token_balance(val)?),
                    12 => loaded_w.push(val),
                    13 => loaded_r.push(val),
                    _ => {}
                }
            }
            1 => {
                let end = pos.checked_add(8)?;
                if end > buf.len() {
                    return None;
                }
                pos = end;
            }
            5 => {
                let end = pos.checked_add(4)?;
                if end > buf.len() {
                    return None;
                }
                pos = end;
            }
            _ => return None,
        }
    }

    Some(ParsedMeta {
        failed,
        fee,
        cu,
        signer_sol_pre,
        signer_sol_post,
        logs,
        pre_token_bals,
        post_token_bals,
        inner_groups,
        loaded_w,
        loaded_r,
    })
}

// ---------------------------------------------------------------------------
// Output row structs
// ---------------------------------------------------------------------------

pub struct SwapRow {
    pub slot: u64,
    pub tx_idx: u32,
    pub swap_idx: u16,
    pub block_ts: Option<i64>,
    pub dex: &'static str,
    pub dex_id: u8,
    pub pool_id: String,
    pub is_cpi: bool,
    pub input_mint: String,
    pub output_mint: String,
    pub amount_in: u64,
    pub amount_out: u64,
    pub fee_in: u64,
    pub fee_out: u64,
    pub is_buy: Option<bool>,
    pub vsol: Option<f64>,
    pub vtok: Option<f64>,
    pub px: Option<f64>,
    pub orientation: &'static str,
    pub is_t22: bool,
    pub vsol_drained: bool,
    pub token_decimals: Option<u8>,
    pub has_transfer_fee_hint: bool,
    pub raw_event: Vec<u8>,
}

pub struct FundingRow {
    pub ix_seq: u16,
    pub ix_kind: &'static str,
    pub from_pk: [u8; 32],
    pub to_pk: [u8; 32],
    pub lamports: u64,
    pub is_cpi: bool,
}

pub struct PoolCreateRow {
    pub dex: &'static str,
    pub dex_id: u8,
    pub dev_pk: [u8; 32],
    pub pool_pk: [u8; 32],
    pub is_cpi: bool,
}

// ---------------------------------------------------------------------------
// Event & instruction helpers
// ---------------------------------------------------------------------------

#[inline]
fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

#[inline]
fn rd_u128(b: &[u8], off: usize) -> u128 {
    u128::from_le_bytes(b[off..off + 16].try_into().unwrap())
}

#[inline]
fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

/// Orientation / pool vault metadata collected from outer & inner DEX instructions.
#[derive(Clone, Debug)]
pub struct PoolHint {
    pub dex: Dex,
    pub pool_id: String,
    pub vault_a: Option<u32>,
    pub vault_b: Option<u32>,
    pub mint_a: Option<String>,
    pub mint_b: Option<String>,
}

#[inline]
fn key_b58(all_keys: &[&[u8]], idx: usize) -> Option<String> {
    all_keys.get(idx).map(|k| b58(k))
}

/// Extract pool_id + vault account indices + optional mint pubkeys from a DEX instruction.
pub fn collect_pool_hint(
    dex: Dex,
    accs: &[u8],
    data: &[u8],
    all_keys: &[&[u8]],
) -> Option<PoolHint> {
    match dex {
        Dex::PumpSwap => {
            if data.len() < 8 {
                return None;
            }
            let d = &data[..8];
            if d == DISC_IX_BUY
                || d == DISC_IX_SELL
                || d == DISC_IX_BUY_EXACT_QUOTE_IN
                || d == DISC_IX_BUY_V2
                || d == DISC_IX_SELL_V2
                || d == DISC_IX_BUY_EXACT_QUOTE_IN_V2
            {
                if accs.len() < 9 {
                    return None;
                }
                let pool_id = key_b58(all_keys, accs[0] as usize)?;
                return Some(PoolHint {
                    dex,
                    pool_id,
                    vault_a: Some(accs[7] as u32), // pool_base_token_account
                    vault_b: Some(accs[8] as u32), // pool_quote_token_account
                    mint_a: key_b58(all_keys, accs[3] as usize), // base_mint
                    mint_b: key_b58(all_keys, accs[4] as usize), // quote_mint
                });
            }
            None
        }
        Dex::RaydiumCpmm => {
            if data.len() < 8 {
                return None;
            }
            let d = &data[..8];
            if d == [0x8f, 0xbe, 0x5a, 0xda, 0xc4, 0x1e, 0x33, 0xde] // swap_base_input
                || d == [0x37, 0xd9, 0x62, 0x56, 0xa3, 0x4a, 0xb4, 0xad] // swap_base_output
            {
                if accs.len() < 12 {
                    return None;
                }
                let pool_id = key_b58(all_keys, accs[3] as usize)?;
                return Some(PoolHint {
                    dex,
                    pool_id,
                    vault_a: Some(accs[6] as u32), // input_vault
                    vault_b: Some(accs[7] as u32), // output_vault
                    mint_a: key_b58(all_keys, accs[10] as usize), // input_token_mint
                    mint_b: key_b58(all_keys, accs[11] as usize), // output_token_mint
                });
            }
            None
        }
        Dex::RaydiumClmm => {
            if data.len() < 8 {
                return None;
            }
            let d = &data[..8];
            if d == DISC_IX_SWAP {
                if accs.len() < 7 {
                    return None;
                }
                let pool_id = key_b58(all_keys, accs[2] as usize)?;
                return Some(PoolHint {
                    dex,
                    pool_id,
                    vault_a: Some(accs[5] as u32), // input_vault
                    vault_b: Some(accs[6] as u32), // output_vault
                    mint_a: None,
                    mint_b: None,
                });
            } else if d == DISC_IX_SWAP_V2 {
                if accs.len() < 12 {
                    return None;
                }
                let pool_id = key_b58(all_keys, accs[2] as usize)?;
                return Some(PoolHint {
                    dex,
                    pool_id,
                    vault_a: Some(accs[5] as u32), // input_vault
                    vault_b: Some(accs[6] as u32), // output_vault
                    mint_a: key_b58(all_keys, accs[10] as usize), // input_vault_mint
                    mint_b: key_b58(all_keys, accs[11] as usize), // output_vault_mint
                });
            }
            None
        }
        Dex::OrcaWhirlpool => {
            if data.len() < 8 {
                return None;
            }
            let d = &data[..8];
            if d == DISC_IX_SWAP {
                if accs.len() < 7 {
                    return None;
                }
                let pool_id = key_b58(all_keys, accs[2] as usize)?;
                return Some(PoolHint {
                    dex,
                    pool_id,
                    vault_a: Some(accs[4] as u32), // token_vault_a
                    vault_b: Some(accs[6] as u32), // token_vault_b
                    mint_a: None,
                    mint_b: None,
                });
            } else if d == DISC_IX_SWAP_V2 {
                if accs.len() < 11 {
                    return None;
                }
                let pool_id = key_b58(all_keys, accs[4] as usize)?;
                return Some(PoolHint {
                    dex,
                    pool_id,
                    vault_a: Some(accs[8] as u32), // token_vault_a
                    vault_b: Some(accs[10] as u32), // token_vault_b
                    mint_a: key_b58(all_keys, accs[5] as usize), // token_mint_a
                    mint_b: key_b58(all_keys, accs[6] as usize), // token_mint_b
                });
            }
            None
        }
        Dex::MeteoraDlmm => {
            if data.len() < 8 {
                return None;
            }
            let d = &data[..8];
            if d == DISC_IX_SWAP
                || d == DISC_IX_SWAP2
                || d == DISC_IX_SWAP_EXACT_OUT
                || d == DISC_IX_SWAP_EXACT_OUT2
                || d == DISC_IX_SWAP_IMPACT
                || d == DISC_IX_SWAP_IMPACT2
            {
                if accs.len() < 8 {
                    return None;
                }
                let pool_id = key_b58(all_keys, accs[0] as usize)?;
                return Some(PoolHint {
                    dex,
                    pool_id,
                    vault_a: Some(accs[2] as u32), // reserve_x
                    vault_b: Some(accs[3] as u32), // reserve_y
                    mint_a: key_b58(all_keys, accs[6] as usize), // token_x_mint
                    mint_b: key_b58(all_keys, accs[7] as usize), // token_y_mint
                });
            }
            None
        }
        Dex::RaydiumV4 => {
            if !data.is_empty() && (data[0] == 9 || data[0] == 11) && accs.len() >= 17 {
                let pool_id = key_b58(all_keys, accs[1] as usize)?;
                // 18-acc layout has target_orders at accs[4], vaults at 5 & 6;
                // 17-acc layout has vaults at 4 & 5.
                let (va, vb) = if accs.len() >= 18 {
                    (accs[5] as u32, accs[6] as u32)
                } else {
                    (accs[4] as u32, accs[5] as u32)
                };
                return Some(PoolHint {
                    dex,
                    pool_id,
                    vault_a: Some(va), // pool_coin_token_account
                    vault_b: Some(vb), // pool_pc_token_account
                    mint_a: None,
                    mint_b: None,
                });
            } else if !data.is_empty() && (data[0] == 16 || data[0] == 17) && accs.len() >= 8 {
                // swapBaseInV2 (16) / swapBaseOutV2 (17): [0:token_prog, 1:amm, 2:auth, 3:coin_vault, 4:pc_vault, ...]
                let pool_id = key_b58(all_keys, accs[1] as usize)?;
                return Some(PoolHint {
                    dex,
                    pool_id,
                    vault_a: Some(accs[3] as u32), // pool_coin_token_account
                    vault_b: Some(accs[4] as u32), // pool_pc_token_account
                    mint_a: None,
                    mint_b: None,
                });
            }
            None
        }
        Dex::PumpFun => None,
        Dex::RaydiumLaunchLab => {
            if data.len() >= 8 && accs.len() >= 11 {
                let d = &data[..8];
                if d == DISC_LL_BUY_EXACT_IN
                    || d == DISC_LL_BUY_EXACT_OUT
                    || d == DISC_LL_SELL_EXACT_IN
                    || d == DISC_LL_SELL_EXACT_OUT
                {
                    let pool_id = b58(all_keys.get(accs[4] as usize)?);
                    let mint_a = all_keys.get(accs[9] as usize).map(|k| b58(k));
                    let mint_b = all_keys.get(accs[10] as usize).map(|k| b58(k));
                    return Some(PoolHint {
                        dex,
                        pool_id,
                        vault_a: Some(accs[7] as u32),
                        vault_b: Some(accs[8] as u32),
                        mint_a,
                        mint_b,
                    });
                }
            }
            None
        }
    }
}

#[derive(Clone, Debug, Default)]
struct ResolvedSide {
    mint: String,
    decimals: Option<u8>,
    is_t22: bool,
    pre_raw: Option<u128>,
    post_raw: Option<u128>,
    pre_ui: Option<f64>,
    post_ui: Option<f64>,
}

impl ResolvedSide {
    fn from_pair(pre: Option<&TokenBal<'_>>, post: Option<&TokenBal<'_>>, fallback_mint: Option<&str>) -> Self {
        let mint = post
            .map(|b| b.mint)
            .or_else(|| pre.map(|b| b.mint))
            .filter(|s| !s.is_empty())
            .or(fallback_mint)
            .unwrap_or("")
            .to_string();
        let decimals = post
            .filter(|b| b.has_decimals)
            .map(|b| b.decimals)
            .or_else(|| pre.filter(|b| b.has_decimals).map(|b| b.decimals));
        let is_t22 = post.map(|b| b.is_t22()).unwrap_or(false)
            || pre.map(|b| b.is_t22()).unwrap_or(false);
        let pre_raw = pre.filter(|b| b.has_raw_amount).map(|b| b.raw_amount);
        let post_raw = post.filter(|b| b.has_raw_amount).map(|b| b.raw_amount);
        let pre_ui = pre.and_then(|b| b.exact_ui());
        let post_ui = post.and_then(|b| b.exact_ui());
        Self {
            mint,
            decimals,
            is_t22,
            pre_raw,
            post_raw,
            pre_ui,
            post_ui,
        }
    }

    #[inline]
    fn res_ui(&self) -> Option<f64> {
        self.post_ui.or(self.pre_ui)
    }

    #[inline]
    fn ui_of_raw(&self, raw: u64) -> Option<f64> {
        let d = self.decimals?;
        let v = (raw as f64) / 10f64.powi(d as i32);
        if v.is_finite() {
            Some(v)
        } else {
            None
        }
    }

    #[inline]
    fn raw_delta_signed(&self) -> Option<i128> {
        Some(self.post_raw? as i128 - self.pre_raw? as i128)
    }
}

pub struct SwapCtx<'a> {
    pub slot: u64,
    pub tx_idx: u32,
    pub pre_bals: &'a [TokenBal<'a>],
    pub post_bals: &'a [TokenBal<'a>],
    pub pool_hints: &'a [PoolHint],
    pub used_hints: RefCell<Vec<bool>>,
}

impl<'a> SwapCtx<'a> {
    fn bal_pair_by_idx(&self, acc_idx: u32) -> (Option<&TokenBal<'a>>, Option<&TokenBal<'a>>) {
        let pre = self.pre_bals.iter().find(|b| b.account_index == acc_idx);
        let post = self.post_bals.iter().find(|b| b.account_index == acc_idx);
        (pre, post)
    }

    fn mint_info(&self, mint: &str) -> (Option<u8>, bool) {
        if mint.is_empty() {
            return (None, false);
        }
        let mut dec: Option<u8> = None;
        let mut t22 = false;
        for b in self.post_bals.iter().chain(self.pre_bals.iter()) {
            if b.mint == mint {
                if dec.is_none() && b.has_decimals {
                    dec = Some(b.decimals);
                }
                if b.is_t22() {
                    t22 = true;
                }
            }
        }
        (dec, t22)
    }

    fn find_hint(&self, dex: Dex, pool_id: &str) -> Option<&PoolHint> {
        self.pool_hints
            .iter()
            .find(|h| h.dex == dex && h.pool_id == pool_id)
    }

    /// Match the next unconsumed hint for `(dex, pool_id)` in execution order.
    fn take_hint(&self, dex: Dex, pool_id: &str) -> Option<&PoolHint> {
        let mut used = self.used_hints.borrow_mut();
        for (i, h) in self.pool_hints.iter().enumerate() {
            if h.dex == dex && h.pool_id == pool_id && !used.get(i).copied().unwrap_or(false) {
                if i < used.len() {
                    used[i] = true;
                }
                return Some(h);
            }
        }
        None
    }

    /// Collect distinct (pre, post) vault pairs owned by `pool_id`.
    fn vaults_by_owner(&self, pool_id: &str) -> Vec<ResolvedSide> {
        let mut idxs: Vec<u32> = Vec::new();
        for b in self.post_bals.iter().chain(self.pre_bals.iter()) {
            if b.owner == pool_id && !idxs.contains(&b.account_index) {
                idxs.push(b.account_index);
            }
        }
        let mut sides: Vec<ResolvedSide> = Vec::new();
        for idx in idxs {
            let (pre, post) = self.bal_pair_by_idx(idx);
            let s = ResolvedSide::from_pair(pre, post, None);
            if !s.mint.is_empty() && !sides.iter().any(|x| x.mint == s.mint) {
                sides.push(s);
            }
        }
        sides
    }

    /// Resolve a token side from an optional vault account index, falling back to a mint hint.
    fn resolve_side_from_hint_or_mint(
        &self,
        vault_idx: Option<u32>,
        mint_hint: Option<&str>,
    ) -> ResolvedSide {
        if let Some(idx) = vault_idx {
            let (pre, post) = self.bal_pair_by_idx(idx);
            if pre.is_some() || post.is_some() {
                return ResolvedSide::from_pair(pre, post, mint_hint);
            }
        }
        if let Some(m) = mint_hint {
            let (dec, is_t22) = self.mint_info(m);
            return ResolvedSide {
                mint: m.to_string(),
                decimals: dec,
                is_t22,
                ..Default::default()
            };
        }
        ResolvedSide::default()
    }
}

#[inline]
fn guard_px(px: Option<f64>, vsol_drained: bool) -> Option<f64> {
    if vsol_drained {
        return None;
    }
    px.filter(|&p| p.is_finite() && p > 0.0)
}

#[inline]
fn is_vsol_drained(vsol: Option<f64>) -> bool {
    vsol.map(|v| !v.is_finite() || v < 1.0).unwrap_or(false)
}

pub fn decode_pumpfun_trade(raw: &[u8], ctx: &SwapCtx<'_>, is_cpi: bool) -> Option<SwapRow> {
    if raw.len() < 129 || raw[..8] != DISC_PUMPFUN_TRADE {
        return None;
    }
    let mint = b58(&raw[8..40]);
    let sol_raw = rd_u64(raw, 40);
    let tok_raw = rd_u64(raw, 48);
    let is_buy = raw[56] != 0;
    let _wallet_bytes = &raw[57..89];
    let block_ts = i64::from_le_bytes(raw[89..97].try_into().ok()?);
    if !(1_600_000_000..2_500_000_000).contains(&block_ts) {
        return None;
    }
    let vsol_raw = rd_u64(raw, 97);
    let vtok_raw = rd_u64(raw, 105);
    let (bal_dec, is_t22) = ctx.mint_info(&mint);
    let tok_dec = bal_dec.unwrap_or(6);
    let tok_scale = 10f64.powi(tok_dec as i32);
    let vsol_ui = vsol_raw as f64 / 1e9;
    let vtok_ui = vtok_raw as f64 / tok_scale;
    let vsol_drained = vsol_ui < 1.0 || !vsol_ui.is_finite();
    let raw_px = if vtok_ui > 0.0 {
        Some(vsol_ui / vtok_ui)
    } else if tok_raw > 0 {
        Some((sol_raw as f64 / 1e9) / (tok_raw as f64 / tok_scale))
    } else {
        None
    };
    let px = guard_px(raw_px, vsol_drained);
    let (in_mint, out_mint, in_amt, out_amt) = if is_buy {
        (WSOL_MINT_STR.to_string(), mint.clone(), sol_raw, tok_raw)
    } else {
        (mint.clone(), WSOL_MINT_STR.to_string(), tok_raw, sol_raw)
    };
    Some(SwapRow {
        slot: ctx.slot,
        tx_idx: ctx.tx_idx,
        swap_idx: 0,
        block_ts: Some(block_ts),
        dex: "pumpfun",
        dex_id: Dex::PumpFun.id(),
        pool_id: mint,
        is_cpi,
        input_mint: in_mint,
        output_mint: out_mint,
        amount_in: in_amt,
        amount_out: out_amt,
        fee_in: 0,
        fee_out: 0,
        is_buy: Some(is_buy),
        vsol: Some(vsol_ui),
        vtok: Some(vtok_ui),
        px,
        orientation: "Standard_WSOL",
        is_t22,
        vsol_drained,
        token_decimals: Some(tok_dec),
        has_transfer_fee_hint: false,
        raw_event: raw.to_vec(),
    })
}

pub fn decode_launchlab_trade(raw: &[u8], ctx: &SwapCtx<'_>, is_cpi: bool) -> Option<SwapRow> {
    if raw.len() < 138 || raw[..8] != DISC_PUMPFUN_TRADE {
        return None;
    }
    let p = &raw[8..];
    let pool_id = b58(&p[0..32]);
    // 32..40 is total_base_sell
    let vtok_base = rd_u64(p, 40);
    let vsol_base = rd_u64(p, 48);
    // 56..64 real_base_before, 64..72 real_quote_before
    let real_base_after = rd_u64(p, 72);
    let real_quote_after = rd_u64(p, 80);
    let amount_in = rd_u64(p, 88);
    let amount_out = rd_u64(p, 96);
    let protocol_fee = rd_u64(p, 104);
    let platform_fee = rd_u64(p, 112);
    let share_fee = rd_u64(p, 120);
    // v1: trade_direction @ 128 (payload 130..131); v2 adds creator_fee @ 128..136, trade_direction @ 136 (payload >= 138).
    let (creator_fee, dir_off) = if p.len() >= 138 { (rd_u64(p, 128), 136usize) } else { (0u64, 128usize) };
    let is_buy = match p.get(dir_off).copied()? {
        0 => true,
        1 => false,
        _ => return None,
    };
    if p.get(dir_off + 1).is_some_and(|&st| st > 2) {
        return None;
    }
    let hint = ctx.find_hint(Dex::RaydiumLaunchLab, &pool_id);
    let (base_mint, quote_mint, mint_resolved) = match hint {
        Some(h) => (
            h.mint_a.clone().unwrap_or_else(|| pool_id.clone()),
            h.mint_b.clone().unwrap_or_else(|| WSOL_MINT_STR.to_string()),
            h.mint_a.is_some(),
        ),
        None => (pool_id.clone(), WSOL_MINT_STR.to_string(), false),
    };
    let is_wsol_quote = quote_mint == WSOL_MINT_STR;
    let (bal_dec, is_t22) = if mint_resolved { ctx.mint_info(&base_mint) } else { (None, false) };
    let tok_dec = bal_dec.unwrap_or(6);
    let tok_scale = 10f64.powi(tok_dec as i32);
    let vsol_raw = vsol_base.saturating_add(real_quote_after);
    let vtok_raw_opt = vtok_base.checked_sub(real_base_after).filter(|&v| v > 0);
    let vsol_ui = vsol_raw as f64 / 1e9;
    let vtok_ui_opt = vtok_raw_opt.map(|v| v as f64 / tok_scale);
    let vsol_drained = !is_wsol_quote || vsol_ui < 1.0 || !vsol_ui.is_finite();
    let raw_px = match (is_wsol_quote, vtok_ui_opt) {
        (true, Some(vt)) if vt > 0.0 => Some(vsol_ui / vt),
        _ => None,
    };
    let px = guard_px(raw_px, vsol_drained);
    let total_fee = protocol_fee
        .saturating_add(platform_fee)
        .saturating_add(share_fee)
        .saturating_add(creator_fee);
    let (in_mint, out_mint, fee_in, fee_out) = if is_buy {
        (quote_mint, base_mint, total_fee, 0)
    } else {
        (base_mint, quote_mint, 0, total_fee)
    };
    Some(SwapRow {
        slot: ctx.slot,
        tx_idx: ctx.tx_idx,
        swap_idx: 0,
        block_ts: None,
        dex: "raydium_launchlab",
        dex_id: Dex::RaydiumLaunchLab.id(),
        pool_id,
        is_cpi,
        input_mint: in_mint,
        output_mint: out_mint,
        amount_in,
        amount_out,
        fee_in,
        fee_out,
        is_buy: Some(is_buy),
        vsol: if is_wsol_quote { Some(vsol_ui) } else { None },
        vtok: vtok_ui_opt,
        px,
        orientation: if is_wsol_quote { "Standard_WSOL" } else { "Non_WSOL" },
        is_t22,
        vsol_drained,
        token_decimals: if mint_resolved { Some(tok_dec) } else { bal_dec },
        has_transfer_fee_hint: false,
        raw_event: raw.to_vec(),
    })
}

pub fn decode_pumpswap_trade(
    raw: &[u8],
    raw_is_buy: bool,
    ctx: &SwapCtx<'_>,
    is_cpi: bool,
) -> Option<SwapRow> {
    if raw.len() < 184 {
        return None;
    }
    let base_amt_raw = rd_u64(raw, 8 + 8);
    let pool_base_res_raw = rd_u64(raw, 8 + 40);
    let pool_quote_res_raw = rd_u64(raw, 8 + 48);
    let quote_amt_raw = rd_u64(raw, 8 + 56);
    let lp_fee = rd_u64(raw, 8 + 72);
    let proto_fee = rd_u64(raw, 8 + 88);
    // Exact 3-leg PumpSwap fee sum: include coin_creator_fee (field #23 at payload offset 344 -> raw 352..360)
    // when present (backward-compatible with pre-creator-fee events < 360 bytes).
    let coin_creator_fee = if raw.len() >= 360 { rd_u64(raw, 8 + 344) } else { 0 };
    let pool_id = b58(&raw[120..152]);
    let fee_in = lp_fee.saturating_add(proto_fee).saturating_add(coin_creator_fee);

    // Resolve exact base & quote mints/decimals/t22 from ix hint or owner==pool_id balances
    let (mut base_side, mut quote_side) = if let Some(h) = ctx.find_hint(Dex::PumpSwap, &pool_id) {
        let bs = ctx.resolve_side_from_hint_or_mint(h.vault_a, h.mint_a.as_deref());
        let qs = ctx.resolve_side_from_hint_or_mint(h.vault_b, h.mint_b.as_deref());
        (bs, qs)
    } else {
        (ResolvedSide::default(), ResolvedSide::default())
    };

    // Fallback: match pre/post_token_balances where owner == pool_id
    if base_side.mint.is_empty() || quote_side.mint.is_empty() {
        let owned = ctx.vaults_by_owner(&pool_id);
        if owned.len() == 2 {
            let s0 = &owned[0];
            let s1 = &owned[1];
            // Match pre/post raw amounts against emitted pool_base_res_raw / pool_quote_res_raw
            let d0_base = s0
                .post_raw
                .or(s0.pre_raw)
                .map(|r| (r as i128 - pool_base_res_raw as i128).abs())
                .unwrap_or(i128::MAX);
            let d1_base = s1
                .post_raw
                .or(s1.pre_raw)
                .map(|r| (r as i128 - pool_base_res_raw as i128).abs())
                .unwrap_or(i128::MAX);
            let d0_quote = s0
                .post_raw
                .or(s0.pre_raw)
                .map(|r| (r as i128 - pool_quote_res_raw as i128).abs())
                .unwrap_or(i128::MAX);
            let d1_quote = s1
                .post_raw
                .or(s1.pre_raw)
                .map(|r| (r as i128 - pool_quote_res_raw as i128).abs())
                .unwrap_or(i128::MAX);
            if d0_base.saturating_add(d1_quote) <= d1_base.saturating_add(d0_quote) {
                base_side = s0.clone();
                quote_side = s1.clone();
            } else {
                base_side = s1.clone();
                quote_side = s0.clone();
            }
        }
    }

    // Backfill decimals / t22 from any balance entry for that mint if missing
    if base_side.decimals.is_none() && !base_side.mint.is_empty() {
        let (d, t22) = ctx.mint_info(&base_side.mint);
        base_side.decimals = d;
        base_side.is_t22 |= t22;
    }
    if quote_side.decimals.is_none() && !quote_side.mint.is_empty() {
        let (d, t22) = ctx.mint_info(&quote_side.mint);
        quote_side.decimals = d;
        quote_side.is_t22 |= t22;
    }

    let base_is_wsol = base_side.mint == WSOL_MINT_STR;
    let quote_is_wsol = quote_side.mint == WSOL_MINT_STR;
    let is_t22 = base_side.is_t22 || quote_side.is_t22;

    // Input/output from user perspective:
    // BuyEvent (raw_is_buy=true): user sends quote, receives base
    // SellEvent (raw_is_buy=false): user sends base, receives quote
    let (in_mint, out_mint, in_amt, out_amt) = if raw_is_buy {
        (quote_side.mint.clone(), base_side.mint.clone(), quote_amt_raw, base_amt_raw)
    } else {
        (base_side.mint.clone(), quote_side.mint.clone(), base_amt_raw, quote_amt_raw)
    };

    let (orientation, is_buy, vsol, vtok, px, token_decimals) =
        if quote_is_wsol && !base_is_wsol && !base_side.mint.is_empty() {
            let vsol_ui = quote_side.ui_of_raw(pool_quote_res_raw);
            let vtok_ui = base_side.ui_of_raw(pool_base_res_raw);
            let drained = is_vsol_drained(vsol_ui);
            let raw_px = match (vsol_ui, vtok_ui) {
                (Some(vs), Some(vt)) if vt > 0.0 => Some(vs / vt),
                _ => match (quote_side.ui_of_raw(quote_amt_raw), base_side.ui_of_raw(base_amt_raw)) {
                    (Some(s), Some(t)) if t > 0.0 => Some(s / t),
                    _ => None,
                },
            };
            (
                "Standard_WSOL",
                Some(raw_is_buy),
                vsol_ui,
                vtok_ui,
                guard_px(raw_px, drained),
                base_side.decimals,
            )
        } else if base_is_wsol && !quote_is_wsol && !quote_side.mint.is_empty() {
            // Reversed_WSOL: base is WSOL, quote is token -> invert is_buy!
            let vsol_ui = base_side.ui_of_raw(pool_base_res_raw);
            let vtok_ui = quote_side.ui_of_raw(pool_quote_res_raw);
            let drained = is_vsol_drained(vsol_ui);
            let raw_px = match (vsol_ui, vtok_ui) {
                (Some(vs), Some(vt)) if vt > 0.0 => Some(vs / vt),
                _ => match (base_side.ui_of_raw(base_amt_raw), quote_side.ui_of_raw(quote_amt_raw)) {
                    (Some(s), Some(t)) if t > 0.0 => Some(s / t),
                    _ => None,
                },
            };
            (
                "Reversed_WSOL",
                Some(!raw_is_buy),
                vsol_ui,
                vtok_ui,
                guard_px(raw_px, drained),
                quote_side.decimals,
            )
        } else if !base_side.mint.is_empty() && !quote_side.mint.is_empty() {
            ("Non_WSOL", None, None, None, None, None)
        } else {
            ("Unknown", None, None, None, None, None)
        };

    let vsol_drained = is_vsol_drained(vsol);

    Some(SwapRow {
        slot: ctx.slot,
        tx_idx: ctx.tx_idx,
        swap_idx: 0,
        block_ts: None,
        dex: "pumpswap",
        dex_id: Dex::PumpSwap.id(),
        pool_id,
        is_cpi,
        input_mint: in_mint,
        output_mint: out_mint,
        amount_in: in_amt,
        amount_out: out_amt,
        fee_in: if raw_is_buy { fee_in } else { 0 },
        fee_out: if raw_is_buy { 0 } else { fee_in },
        is_buy,
        vsol,
        vtok,
        px,
        orientation,
        is_t22,
        vsol_drained,
        token_decimals,
        has_transfer_fee_hint: false,
        raw_event: raw.to_vec(),
    })
}

pub fn decode_raydium_cpmm_swap(raw: &[u8], ctx: &SwapCtx<'_>, is_cpi: bool) -> Option<SwapRow> {
    if raw.len() < 170 || raw[..8] != DISC_SWAP_EVENT {
        return None;
    }
    let pool_id = b58(&raw[8..40]);
    let in_vault_before = rd_u64(raw, 40);
    let out_vault_before = rd_u64(raw, 48);
    let amt_in = rd_u64(raw, 56);
    let amt_out = rd_u64(raw, 64);
    let in_transfer_fee = rd_u64(raw, 72);
    let out_transfer_fee = rd_u64(raw, 80);
    let in_mint_b = &raw[89..121];
    let out_mint_b = &raw[121..153];
    let in_mint = b58(in_mint_b);
    let out_mint = b58(out_mint_b);
    let trade_fee = rd_u64(raw, 153);
    let creator_fee = rd_u64(raw, 161);

    let (in_dec, in_t22) = ctx.mint_info(&in_mint);
    let (out_dec, out_t22) = ctx.mint_info(&out_mint);
    let is_t22 = in_t22 || out_t22;
    let has_transfer_fee_hint = in_transfer_fee > 0 || out_transfer_fee > 0;

    let in_is_wsol = in_mint_b == WSOL_MINT_BYTES;
    let out_is_wsol = out_mint_b == WSOL_MINT_BYTES;
    let eff_in = amt_in.saturating_sub(in_transfer_fee);
    let eff_out = amt_out.saturating_sub(out_transfer_fee);

    // Canonical pool-level orientation: Raydium CPMM orders token_0 < token_1 by pubkey bytes.
    // Standard_WSOL => token_1 is WSOL (quote), Reversed_WSOL => token_0 is WSOL (base).
    let (token0, token1) = if in_mint_b <= out_mint_b {
        (in_mint_b, out_mint_b)
    } else {
        (out_mint_b, in_mint_b)
    };
    let pool_orientation = if token1 == WSOL_MINT_BYTES && token0 != WSOL_MINT_BYTES {
        "Standard_WSOL"
    } else if token0 == WSOL_MINT_BYTES && token1 != WSOL_MINT_BYTES {
        "Reversed_WSOL"
    } else {
        "Non_WSOL"
    };

    let (orientation, is_buy, vsol, vtok, px, token_decimals) = if in_is_wsol && !out_is_wsol {
        let sol_dec = in_dec.unwrap_or(9);
        let tok_dec = out_dec;
        let vsol_raw = in_vault_before.saturating_add(eff_in);
        let vsol_ui = Some(vsol_raw as f64 / 10f64.powi(sol_dec as i32));
        let vtok_raw = out_vault_before.saturating_sub(eff_out);
        let vtok_ui = tok_dec.map(|d| vtok_raw as f64 / 10f64.powi(d as i32));
        let drained = is_vsol_drained(vsol_ui);
        let raw_px = if let Some(d) = tok_dec {
            if eff_out > 0 {
                Some((eff_in as f64 / 10f64.powi(sol_dec as i32)) / (eff_out as f64 / 10f64.powi(d as i32)))
            } else {
                None
            }
        } else {
            None
        };
        (
            pool_orientation,
            Some(true),
            vsol_ui,
            vtok_ui,
            guard_px(raw_px, drained),
            tok_dec,
        )
    } else if out_is_wsol && !in_is_wsol {
        let sol_dec = out_dec.unwrap_or(9);
        let tok_dec = in_dec;
        let vsol_raw = out_vault_before.saturating_sub(eff_out);
        let vsol_ui = Some(vsol_raw as f64 / 10f64.powi(sol_dec as i32));
        let vtok_raw = in_vault_before.saturating_add(eff_in);
        let vtok_ui = tok_dec.map(|d| vtok_raw as f64 / 10f64.powi(d as i32));
        let drained = is_vsol_drained(vsol_ui);
        let raw_px = if let Some(d) = tok_dec {
            if eff_in > 0 {
                Some((eff_out as f64 / 10f64.powi(sol_dec as i32)) / (eff_in as f64 / 10f64.powi(d as i32)))
            } else {
                None
            }
        } else {
            None
        };
        (
            pool_orientation,
            Some(false),
            vsol_ui,
            vtok_ui,
            guard_px(raw_px, drained),
            tok_dec,
        )
    } else {
        ("Non_WSOL", None, None, None, None, None)
    };

    let vsol_drained = is_vsol_drained(vsol);

    Some(SwapRow {
        slot: ctx.slot,
        tx_idx: ctx.tx_idx,
        swap_idx: 0,
        block_ts: None,
        dex: "raydium_cpmm",
        dex_id: Dex::RaydiumCpmm.id(),
        pool_id,
        is_cpi,
        input_mint: in_mint,
        output_mint: out_mint,
        amount_in: amt_in,
        amount_out: amt_out,
        fee_in: trade_fee.saturating_add(creator_fee),
        fee_out: in_transfer_fee.saturating_add(out_transfer_fee),
        is_buy,
        vsol,
        vtok,
        px,
        orientation,
        is_t22,
        vsol_drained,
        token_decimals,
        has_transfer_fee_hint,
        raw_event: raw.to_vec(),
    })
}

pub fn decode_raydium_clmm_swap(raw: &[u8], ctx: &SwapCtx<'_>, is_cpi: bool) -> Option<SwapRow> {
    if raw.len() < 205 || raw[..8] != DISC_SWAP_EVENT {
        return None;
    }
    let pool_id = b58(&raw[8..40]);
    let amt0 = rd_u64(raw, 136);
    let amt1 = rd_u64(raw, 152);
    let zero_for_one = raw[168] != 0;
    let sqrt_price_x64 = rd_u128(raw, 169);
    let (fee_in, fee_out) = if raw.len() >= 221 {
        let f0 = rd_u64(raw, 205);
        let f1 = rd_u64(raw, 213);
        if zero_for_one {
            (f0, f1)
        } else {
            (f1, f0)
        }
    } else {
        (0, 0)
    };
    let (in_amt, out_amt) = if zero_for_one {
        (amt0, amt1)
    } else {
        (amt1, amt0)
    };
    let sqrt_f = (sqrt_price_x64 as f64) / Q64_SCALE;

    // Resolve token_0 (side0) and token_1 (side1) from ix hint (io vaults) in execution order or owner==pool_id
    let (side0, side1) = if let Some(h) = ctx.take_hint(Dex::RaydiumClmm, &pool_id) {
        let in_s = ctx.resolve_side_from_hint_or_mint(h.vault_a, h.mint_a.as_deref());
        let out_s = ctx.resolve_side_from_hint_or_mint(h.vault_b, h.mint_b.as_deref());
        if zero_for_one {
            (in_s, out_s)
        } else {
            (out_s, in_s)
        }
    } else {
        let owned = ctx.vaults_by_owner(&pool_id);
        if owned.len() == 2 {
            // Try matching vault deltas against zero_for_one direction
            let d0 = owned[0].raw_delta_signed();
            let d1 = owned[1].raw_delta_signed();
            match (d0, d1) {
                (Some(a), Some(b)) if (zero_for_one && a > 0 && b < 0) || (!zero_for_one && a < 0 && b > 0) => {
                    (owned[0].clone(), owned[1].clone())
                }
                (Some(a), Some(b)) if (zero_for_one && a < 0 && b > 0) || (!zero_for_one && a > 0 && b < 0) => {
                    (owned[1].clone(), owned[0].clone())
                }
                _ => (ResolvedSide::default(), ResolvedSide::default()),
            }
        } else {
            (ResolvedSide::default(), ResolvedSide::default())
        }
    };

    let (in_mint, out_mint) = if zero_for_one {
        (side0.mint.clone(), side1.mint.clone())
    } else {
        (side1.mint.clone(), side0.mint.clone())
    };
    let is_t22 = side0.is_t22 || side1.is_t22;
    let s0_wsol = side0.mint == WSOL_MINT_STR;
    let s1_wsol = side1.mint == WSOL_MINT_STR;

    let (orientation, is_buy, vsol, vtok, px, token_decimals) =
        if s1_wsol && !s0_wsol && !side0.mint.is_empty() {
            // token_1 is WSOL (Standard_WSOL): 1->0 is BUY of token_0
            let vsol_ui = side1.res_ui();
            let vtok_ui = side0.res_ui();
            let drained = is_vsol_drained(vsol_ui);
            let raw_px = match (side0.decimals, side1.decimals) {
                (Some(d0), Some(d1)) if sqrt_f > 0.0 => {
                    Some((sqrt_f * sqrt_f) * 10f64.powi(d0 as i32 - d1 as i32))
                }
                _ => match (side1.ui_of_raw(amt1), side0.ui_of_raw(amt0)) {
                    (Some(s), Some(t)) if t > 0.0 => Some(s / t),
                    _ => None,
                },
            };
            (
                "Standard_WSOL",
                Some(!zero_for_one),
                vsol_ui,
                vtok_ui,
                guard_px(raw_px, drained),
                side0.decimals,
            )
        } else if s0_wsol && !s1_wsol && !side1.mint.is_empty() {
            // token_0 is WSOL (Reversed_WSOL): 0->1 is BUY of token_1
            let vsol_ui = side0.res_ui();
            let vtok_ui = side1.res_ui();
            let drained = is_vsol_drained(vsol_ui);
            let raw_px = match (side0.decimals, side1.decimals) {
                (Some(d0), Some(d1)) if sqrt_f > 0.0 => {
                    let p01 = (sqrt_f * sqrt_f) * 10f64.powi(d0 as i32 - d1 as i32);
                    if p01 > 0.0 && p01.is_finite() {
                        Some(1.0 / p01)
                    } else {
                        None
                    }
                }
                _ => match (side0.ui_of_raw(amt0), side1.ui_of_raw(amt1)) {
                    (Some(s), Some(t)) if t > 0.0 => Some(s / t),
                    _ => None,
                },
            };
            (
                "Reversed_WSOL",
                Some(zero_for_one),
                vsol_ui,
                vtok_ui,
                guard_px(raw_px, drained),
                side1.decimals,
            )
        } else if !side0.mint.is_empty() && !side1.mint.is_empty() {
            ("Non_WSOL", None, None, None, None, None)
        } else {
            ("Unknown", None, None, None, None, None)
        };

    let vsol_drained = is_vsol_drained(vsol);

    Some(SwapRow {
        slot: ctx.slot,
        tx_idx: ctx.tx_idx,
        swap_idx: 0,
        block_ts: None,
        dex: "raydium_clmm",
        dex_id: Dex::RaydiumClmm.id(),
        pool_id,
        is_cpi,
        input_mint: in_mint,
        output_mint: out_mint,
        amount_in: in_amt,
        amount_out: out_amt,
        fee_in,
        fee_out,
        is_buy,
        vsol,
        vtok,
        px,
        orientation,
        is_t22,
        vsol_drained,
        token_decimals,
        has_transfer_fee_hint: false,
        raw_event: raw.to_vec(),
    })
}

pub fn decode_orca_traded(raw: &[u8], ctx: &SwapCtx<'_>, is_cpi: bool) -> Option<SwapRow> {
    if raw.len() < 121 || raw[..8] != DISC_ORCA_TRADED {
        return None;
    }
    let pool_id = b58(&raw[8..40]);
    let a_to_b = raw[40] != 0;
    let post_sqrt = rd_u128(raw, 57);
    let in_amt = rd_u64(raw, 73);
    let out_amt = rd_u64(raw, 81);
    let in_transfer_fee = rd_u64(raw, 89);
    let out_transfer_fee = rd_u64(raw, 97);
    let lp_fee = rd_u64(raw, 105);
    let proto_fee = rd_u64(raw, 113);
    let sqrt_f = (post_sqrt as f64) / Q64_SCALE;
    let has_transfer_fee_hint = in_transfer_fee > 0 || out_transfer_fee > 0;

    let (side_a, side_b) = if let Some(h) = ctx.find_hint(Dex::OrcaWhirlpool, &pool_id) {
        let sa = ctx.resolve_side_from_hint_or_mint(h.vault_a, h.mint_a.as_deref());
        let sb = ctx.resolve_side_from_hint_or_mint(h.vault_b, h.mint_b.as_deref());
        (sa, sb)
    } else {
        let owned = ctx.vaults_by_owner(&pool_id);
        if owned.len() == 2 {
            let d0 = owned[0].raw_delta_signed();
            let d1 = owned[1].raw_delta_signed();
            match (d0, d1) {
                (Some(a), Some(b)) if (a_to_b && a > 0 && b < 0) || (!a_to_b && a < 0 && b > 0) => {
                    (owned[0].clone(), owned[1].clone())
                }
                (Some(a), Some(b)) if (a_to_b && a < 0 && b > 0) || (!a_to_b && a > 0 && b < 0) => {
                    (owned[1].clone(), owned[0].clone())
                }
                _ => (ResolvedSide::default(), ResolvedSide::default()),
            }
        } else {
            (ResolvedSide::default(), ResolvedSide::default())
        }
    };

    let (in_mint, out_mint) = if a_to_b {
        (side_a.mint.clone(), side_b.mint.clone())
    } else {
        (side_b.mint.clone(), side_a.mint.clone())
    };
    let is_t22 = side_a.is_t22 || side_b.is_t22;
    let a_wsol = side_a.mint == WSOL_MINT_STR;
    let b_wsol = side_b.mint == WSOL_MINT_STR;

    let (orientation, is_buy, vsol, vtok, px, token_decimals) =
        if b_wsol && !a_wsol && !side_a.mint.is_empty() {
            // B is WSOL (Standard_WSOL): b->a (!a_to_b) is BUY of A
            let vsol_ui = side_b.res_ui();
            let vtok_ui = side_a.res_ui();
            let drained = is_vsol_drained(vsol_ui);
            let raw_px = match (side_a.decimals, side_b.decimals) {
                (Some(da), Some(db)) if sqrt_f > 0.0 => {
                    Some((sqrt_f * sqrt_f) * 10f64.powi(da as i32 - db as i32))
                }
                _ => {
                    let (sol_r, tok_r) = if !a_to_b { (in_amt, out_amt) } else { (out_amt, in_amt) };
                    match (side_b.ui_of_raw(sol_r), side_a.ui_of_raw(tok_r)) {
                        (Some(s), Some(t)) if t > 0.0 => Some(s / t),
                        _ => None,
                    }
                }
            };
            (
                "Standard_WSOL",
                Some(!a_to_b),
                vsol_ui,
                vtok_ui,
                guard_px(raw_px, drained),
                side_a.decimals,
            )
        } else if a_wsol && !b_wsol && !side_b.mint.is_empty() {
            // A is WSOL (Reversed_WSOL): a->b (a_to_b) is BUY of B
            let vsol_ui = side_a.res_ui();
            let vtok_ui = side_b.res_ui();
            let drained = is_vsol_drained(vsol_ui);
            let raw_px = match (side_a.decimals, side_b.decimals) {
                (Some(da), Some(db)) if sqrt_f > 0.0 => {
                    let pab = (sqrt_f * sqrt_f) * 10f64.powi(da as i32 - db as i32);
                    if pab > 0.0 && pab.is_finite() {
                        Some(1.0 / pab)
                    } else {
                        None
                    }
                }
                _ => {
                    let (sol_r, tok_r) = if a_to_b { (in_amt, out_amt) } else { (out_amt, in_amt) };
                    match (side_a.ui_of_raw(sol_r), side_b.ui_of_raw(tok_r)) {
                        (Some(s), Some(t)) if t > 0.0 => Some(s / t),
                        _ => None,
                    }
                }
            };
            (
                "Reversed_WSOL",
                Some(a_to_b),
                vsol_ui,
                vtok_ui,
                guard_px(raw_px, drained),
                side_b.decimals,
            )
        } else if !side_a.mint.is_empty() && !side_b.mint.is_empty() {
            ("Non_WSOL", None, None, None, None, None)
        } else {
            ("Unknown", None, None, None, None, None)
        };

    let vsol_drained = is_vsol_drained(vsol);

    Some(SwapRow {
        slot: ctx.slot,
        tx_idx: ctx.tx_idx,
        swap_idx: 0,
        block_ts: None,
        dex: "orca_whirlpool",
        dex_id: Dex::OrcaWhirlpool.id(),
        pool_id,
        is_cpi,
        input_mint: in_mint,
        output_mint: out_mint,
        amount_in: in_amt,
        amount_out: out_amt,
        fee_in: lp_fee.saturating_add(proto_fee),
        fee_out: in_transfer_fee.saturating_add(out_transfer_fee),
        is_buy,
        vsol,
        vtok,
        px,
        orientation,
        is_t22,
        vsol_drained,
        token_decimals,
        has_transfer_fee_hint,
        raw_event: raw.to_vec(),
    })
}

pub fn meteora_event_key(raw: &[u8]) -> Option<MeteoraEventKey> {
    let evt = if raw.len() >= 145 && raw[..8] == ANCHOR_EVENT_IX_TAG {
        &raw[8..]
    } else {
        raw
    };
    if evt.len() < 137 || evt[..8] != DISC_METEORA_SWAP {
        return None;
    }
    let mut lb = [0u8; 32];
    lb.copy_from_slice(&evt[8..40]);
    let start_bin = i32::from_le_bytes(evt[72..76].try_into().ok()?);
    let end_bin = i32::from_le_bytes(evt[76..80].try_into().ok()?);
    let amt_in = rd_u64(evt, 80);
    let amt_out = rd_u64(evt, 88);
    Some((lb, amt_in, amt_out, start_bin, end_bin))
}

pub fn decode_meteora_swap(raw: &[u8], ctx: &SwapCtx<'_>, is_cpi: bool) -> Option<SwapRow> {
    let evt = if raw.len() >= 145 && raw[..8] == ANCHOR_EVENT_IX_TAG {
        &raw[8..]
    } else {
        raw
    };
    if evt.len() < 137 || evt[..8] != DISC_METEORA_SWAP {
        return None;
    }
    let lb_pair = b58(&evt[8..40]);
    let amt_in = rd_u64(evt, 80);
    let amt_out = rd_u64(evt, 88);
    let swap_for_y = evt[96] != 0;
    let fee = rd_u64(evt, 97);
    let proto_fee = rd_u64(evt, 105);

    let (side_x, side_y) = if let Some(h) = ctx.find_hint(Dex::MeteoraDlmm, &lb_pair) {
        let sx = ctx.resolve_side_from_hint_or_mint(h.vault_a, h.mint_a.as_deref());
        let sy = ctx.resolve_side_from_hint_or_mint(h.vault_b, h.mint_b.as_deref());
        (sx, sy)
    } else {
        let owned = ctx.vaults_by_owner(&lb_pair);
        if owned.len() == 2 {
            let d0 = owned[0].raw_delta_signed();
            let d1 = owned[1].raw_delta_signed();
            match (d0, d1) {
                (Some(a), Some(b)) if (swap_for_y && a > 0 && b < 0) || (!swap_for_y && a < 0 && b > 0) => {
                    (owned[0].clone(), owned[1].clone())
                }
                (Some(a), Some(b)) if (swap_for_y && a < 0 && b > 0) || (!swap_for_y && a > 0 && b < 0) => {
                    (owned[1].clone(), owned[0].clone())
                }
                _ => (ResolvedSide::default(), ResolvedSide::default()),
            }
        } else {
            (ResolvedSide::default(), ResolvedSide::default())
        }
    };

    let (in_mint, out_mint) = if swap_for_y {
        (side_x.mint.clone(), side_y.mint.clone())
    } else {
        (side_y.mint.clone(), side_x.mint.clone())
    };
    let is_t22 = side_x.is_t22 || side_y.is_t22;
    let x_wsol = side_x.mint == WSOL_MINT_STR;
    let y_wsol = side_y.mint == WSOL_MINT_STR;

    let (orientation, is_buy, vsol, vtok, px, token_decimals) =
        if y_wsol && !x_wsol && !side_x.mint.is_empty() {
            // Y is WSOL (Standard_WSOL): y->x (!swap_for_y) is BUY of X
            let vsol_ui = side_y.res_ui();
            let vtok_ui = side_x.res_ui();
            let drained = is_vsol_drained(vsol_ui);
            let (sol_r, tok_r) = if !swap_for_y { (amt_in, amt_out) } else { (amt_out, amt_in) };
            let raw_px = match (side_y.ui_of_raw(sol_r), side_x.ui_of_raw(tok_r)) {
                (Some(s), Some(t)) if t > 0.0 => Some(s / t),
                _ => None,
            };
            (
                "Standard_WSOL",
                Some(!swap_for_y),
                vsol_ui,
                vtok_ui,
                guard_px(raw_px, drained),
                side_x.decimals,
            )
        } else if x_wsol && !y_wsol && !side_y.mint.is_empty() {
            // X is WSOL (Reversed_WSOL): x->y (swap_for_y) is BUY of Y
            let vsol_ui = side_x.res_ui();
            let vtok_ui = side_y.res_ui();
            let drained = is_vsol_drained(vsol_ui);
            let (sol_r, tok_r) = if swap_for_y { (amt_in, amt_out) } else { (amt_out, amt_in) };
            let raw_px = match (side_x.ui_of_raw(sol_r), side_y.ui_of_raw(tok_r)) {
                (Some(s), Some(t)) if t > 0.0 => Some(s / t),
                _ => None,
            };
            (
                "Reversed_WSOL",
                Some(swap_for_y),
                vsol_ui,
                vtok_ui,
                guard_px(raw_px, drained),
                side_y.decimals,
            )
        } else if !side_x.mint.is_empty() && !side_y.mint.is_empty() {
            ("Non_WSOL", None, None, None, None, None)
        } else {
            ("Unknown", None, None, None, None, None)
        };

    let vsol_drained = is_vsol_drained(vsol);

    Some(SwapRow {
        slot: ctx.slot,
        tx_idx: ctx.tx_idx,
        swap_idx: 0,
        block_ts: None,
        dex: "meteora_dlmm",
        dex_id: Dex::MeteoraDlmm.id(),
        pool_id: lb_pair,
        is_cpi,
        input_mint: in_mint,
        output_mint: out_mint,
        amount_in: amt_in,
        amount_out: amt_out,
        fee_in: fee,
        fee_out: proto_fee,
        is_buy,
        vsol,
        vtok,
        px,
        orientation,
        is_t22,
        vsol_drained,
        token_decimals,
        has_transfer_fee_hint: false,
        raw_event: evt.to_vec(),
    })
}

pub fn decode_raydium_v4_log(
    raw: &[u8],
    pool_id: &str,
    ctx: &SwapCtx<'_>,
    is_cpi: bool,
) -> Option<SwapRow> {
    if raw.len() < 57 || (raw[0] != 3 && raw[0] != 4) {
        return None;
    }
    let f0 = rd_u64(raw, 1);
    let f1 = rd_u64(raw, 9);
    let f6 = rd_u64(raw, 49);
    let (in_amt, out_amt) = if raw[0] == 3 { (f0, f6) } else { (f6, f1) };

    let (coin, pc) = if let Some(h) = ctx.find_hint(Dex::RaydiumV4, pool_id) {
        let c = ctx.resolve_side_from_hint_or_mint(h.vault_a, h.mint_a.as_deref());
        let p = ctx.resolve_side_from_hint_or_mint(h.vault_b, h.mint_b.as_deref());
        (c, p)
    } else {
        (ResolvedSide::default(), ResolvedSide::default())
    };

    let is_t22 = coin.is_t22 || pc.is_t22;
    let coin_wsol = coin.mint == WSOL_MINT_STR;
    let pc_wsol = pc.mint == WSOL_MINT_STR;

    // Determine direction from actual vault balance deltas (pre->post)
    let coin_delta = coin.raw_delta_signed();
    let pc_delta = pc.raw_delta_signed();
    let (in_mint, out_mint, coin_to_pc) = match (coin_delta, pc_delta) {
        (Some(cd), Some(pd)) if cd > 0 && pd < 0 => (coin.mint.clone(), pc.mint.clone(), Some(true)),
        (Some(cd), Some(pd)) if cd < 0 && pd > 0 => (pc.mint.clone(), coin.mint.clone(), Some(false)),
        _ => (String::new(), String::new(), None),
    };

    let (orientation, is_buy, vsol, vtok, px, token_decimals) =
        if pc_wsol && !coin_wsol && !coin.mint.is_empty() {
            let vsol_ui = pc.res_ui();
            let vtok_ui = coin.res_ui();
            let drained = is_vsol_drained(vsol_ui);
            let is_buy = coin_to_pc.map(|c2p| !c2p);
            let raw_px = match is_buy {
                Some(true) => match (pc.ui_of_raw(in_amt), coin.ui_of_raw(out_amt)) {
                    (Some(s), Some(t)) if t > 0.0 => Some(s / t),
                    _ => None,
                },
                Some(false) => match (pc.ui_of_raw(out_amt), coin.ui_of_raw(in_amt)) {
                    (Some(s), Some(t)) if t > 0.0 => Some(s / t),
                    _ => None,
                },
                None => match (vsol_ui, vtok_ui) {
                    (Some(vs), Some(vt)) if vt > 0.0 => Some(vs / vt),
                    _ => None,
                },
            };
            (
                "Standard_WSOL",
                is_buy,
                vsol_ui,
                vtok_ui,
                guard_px(raw_px, drained),
                coin.decimals,
            )
        } else if coin_wsol && !pc_wsol && !pc.mint.is_empty() {
            let vsol_ui = coin.res_ui();
            let vtok_ui = pc.res_ui();
            let drained = is_vsol_drained(vsol_ui);
            let is_buy = coin_to_pc;
            let raw_px = match is_buy {
                Some(true) => match (coin.ui_of_raw(in_amt), pc.ui_of_raw(out_amt)) {
                    (Some(s), Some(t)) if t > 0.0 => Some(s / t),
                    _ => None,
                },
                Some(false) => match (coin.ui_of_raw(out_amt), pc.ui_of_raw(in_amt)) {
                    (Some(s), Some(t)) if t > 0.0 => Some(s / t),
                    _ => None,
                },
                None => match (vsol_ui, vtok_ui) {
                    (Some(vs), Some(vt)) if vt > 0.0 => Some(vs / vt),
                    _ => None,
                },
            };
            (
                "Reversed_WSOL",
                is_buy,
                vsol_ui,
                vtok_ui,
                guard_px(raw_px, drained),
                pc.decimals,
            )
        } else if !coin.mint.is_empty() && !pc.mint.is_empty() {
            ("Non_WSOL", None, None, None, None, None)
        } else {
            ("Unknown", None, None, None, None, None)
        };

    let vsol_drained = is_vsol_drained(vsol);

    Some(SwapRow {
        slot: ctx.slot,
        tx_idx: ctx.tx_idx,
        swap_idx: 0,
        block_ts: None,
        dex: "raydium_v4",
        dex_id: Dex::RaydiumV4.id(),
        pool_id: pool_id.to_string(),
        is_cpi,
        input_mint: in_mint,
        output_mint: out_mint,
        amount_in: in_amt,
        amount_out: out_amt,
        fee_in: 0,
        fee_out: 0,
        is_buy,
        vsol,
        vtok,
        px,
        orientation,
        is_t22,
        vsol_drained,
        token_decimals,
        has_transfer_fee_hint: false,
        raw_event: raw.to_vec(),
    })
}

/// Extract SystemProgram transfer/createAccount/createAccountWithSeed/transferWithSeed funding edge.
pub fn decode_system_funding(
    accs: &[u8],
    data: &[u8],
    all_keys: &[&[u8]],
    min_lamports: u64,
    is_cpi: bool,
) -> Option<FundingRow> {
    if data.len() < 12 {
        return None;
    }
    let disc = rd_u32(data, 0);
    let (ix_kind, from_i, to_i, lamports) = match disc {
        0 => {
            // createAccount (0): [0: from, 1: to], lamports @ 4..12
            if accs.len() < 2 {
                return None;
            }
            ("create_account", accs[0] as usize, accs[1] as usize, rd_u64(data, 4))
        }
        2 => {
            // transfer (2): [0: from, 1: to], lamports @ 4..12
            if accs.len() < 2 {
                return None;
            }
            ("transfer", accs[0] as usize, accs[1] as usize, rd_u64(data, 4))
        }
        3 => {
            // createAccountWithSeed (3): [0: from, 1: to], disc(4) + base(32) + seed_len(8) + seed + lamports(8)
            if accs.len() < 2 || data.len() < 52 {
                return None;
            }
            let seed_len = usize::try_from(rd_u64(data, 36)).ok()?;
            if seed_len > 32 {
                return None;
            }
            let lamp_off = 44usize.checked_add(seed_len)?;
            let lamp_end = lamp_off.checked_add(8)?;
            if lamp_end > data.len() {
                return None;
            }
            (
                "create_account_with_seed",
                accs[0] as usize,
                accs[1] as usize,
                rd_u64(data, lamp_off),
            )
        }
        11 => {
            // transferWithSeed (11): [0: from, 1: base, 2: to], lamports @ 4..12
            if accs.len() < 3 {
                return None;
            }
            (
                "transfer_with_seed",
                accs[0] as usize,
                accs[2] as usize,
                rd_u64(data, 4),
            )
        }
        _ => return None,
    };
    if from_i == to_i || lamports < min_lamports || from_i >= all_keys.len() || to_i >= all_keys.len() {
        return None;
    }
    let from_pk = slice_to_32(all_keys[from_i])?;
    let to_pk = slice_to_32(all_keys[to_i])?;
    Some(FundingRow {
        ix_seq: 0,
        ix_kind,
        from_pk,
        to_pk,
        lamports,
        is_cpi,
    })
}

/// Detect pool creation / initialize instruction across all 8 DEXs.
pub fn decode_pool_create(
    dex: Dex,
    accs: &[u8],
    data: &[u8],
    all_keys: &[&[u8]],
    signer_pk: [u8; 32],
    is_cpi: bool,
) -> Option<PoolCreateRow> {
    let (pool_acc_pos, dev_acc_pos): (usize, Option<usize>) = match dex {
        Dex::PumpFun => {
            if data.len() >= 8 && data[..8] == DISC_CREATE {
                (0, Some(7))
            } else if data.len() >= 8 && data[..8] == DISC_CREATE_V2 {
                (0, Some(5))
            } else {
                return None;
            }
        }
        Dex::RaydiumLaunchLab => {
            if data.len() >= 8
                && accs.len() >= 6
                && (data[..8] == DISC_LL_INITIALIZE
                    || data[..8] == DISC_LL_INITIALIZE_V2
                    || data[..8] == DISC_LL_INITIALIZE_T22)
            {
                (5, Some(1))
            } else {
                return None;
            }
        }
        Dex::PumpSwap => {
            if data.len() >= 8 && data[..8] == DISC_CREATE_POOL {
                (0, Some(2))
            } else {
                return None;
            }
        }
        Dex::RaydiumCpmm => {
            if data.len() >= 8 && (data[..8] == DISC_CPMM_INIT || data[..8] == DISC_CPMM_INIT_PERM) {
                (3, Some(0))
            } else {
                return None;
            }
        }
        Dex::RaydiumClmm => {
            if data.len() >= 8 && data[..8] == DISC_CREATE_POOL {
                (2, Some(0))
            } else {
                return None;
            }
        }
        Dex::OrcaWhirlpool => {
            if data.len() >= 8 && data[..8] == DISC_ORCA_INIT {
                (4, Some(3))
            } else if data.len() >= 8 && data[..8] == DISC_ORCA_INIT_V2 {
                (6, Some(5))
            } else {
                return None;
            }
        }
        Dex::MeteoraDlmm => {
            if data.len() >= 8
                && (data[..8] == DISC_MET_INIT_LB
                    || data[..8] == DISC_MET_INIT_LB2
                    || data[..8] == DISC_MET_INIT_CUST
                    || data[..8] == DISC_MET_INIT_CUST2
                    || data[..8] == DISC_MET_INIT_PERM)
            {
                (0, None)
            } else {
                return None;
            }
        }
        Dex::RaydiumV4 => {
            if !data.is_empty() && data[0] == 1 && accs.len() >= 21 {
                (4, Some(17))
            } else {
                return None;
            }
        }
    };

    let key_idx = *accs.get(pool_acc_pos)? as usize;
    let pool_pk = slice_to_32(*all_keys.get(key_idx)?)?;
    let dev_pk = dev_acc_pos
        .and_then(|pos| accs.get(pos))
        .and_then(|&ki| all_keys.get(ki as usize))
        .and_then(|pk| slice_to_32(pk))
        .unwrap_or(signer_pk);
    Some(PoolCreateRow {
        dex: dex.as_str(),
        dex_id: dex.id(),
        dev_pk,
        pool_pk,
        is_cpi,
    })
}

/// Decode base64 `Program data:` or `ray_log:` payloads from tx logs.
pub fn parse_logs_for_swaps(
    logs: &[&[u8]],
    ctx: &SwapCtx<'_>,
    ray_v4_pools: &[String],
    meteora_cpi_counts: &mut HashMap<MeteoraEventKey, usize>,
    out_swaps: &mut Vec<SwapRow>,
) {
    let mut prog_stack: Vec<(&str, Option<Dex>)> = Vec::with_capacity(8);
    let mut ray_v4_idx = 0usize;

    for raw_line in logs {
        let Ok(line) = std::str::from_utf8(raw_line) else {
            continue;
        };
        if let Some(b64_s) = line.strip_prefix("Program data: ") {
            let Ok(bytes) = B64.decode(b64_s.trim()) else {
                continue;
            };
            if bytes.len() < 8 {
                continue;
            }
            let cur_dex = prog_stack.last().copied().and_then(|(_, d)| d);
            let is_cpi = prog_stack.len() > 1;
            let disc: [u8; 8] = bytes[..8].try_into().unwrap();
            let decoded = match (cur_dex, disc) {
                (Some(Dex::PumpFun), DISC_PUMPFUN_TRADE) => {
                    decode_pumpfun_trade(&bytes, ctx, is_cpi)
                }
                (Some(Dex::RaydiumLaunchLab), DISC_PUMPFUN_TRADE) => {
                    decode_launchlab_trade(&bytes, ctx, is_cpi)
                }
                (Some(Dex::PumpSwap), DISC_PUMPSWAP_BUY) => {
                    decode_pumpswap_trade(&bytes, true, ctx, is_cpi)
                }
                (Some(Dex::PumpSwap), DISC_PUMPSWAP_SELL) => {
                    decode_pumpswap_trade(&bytes, false, ctx, is_cpi)
                }
                (Some(Dex::RaydiumCpmm), DISC_SWAP_EVENT) => {
                    decode_raydium_cpmm_swap(&bytes, ctx, is_cpi)
                }
                (Some(Dex::RaydiumClmm), DISC_SWAP_EVENT) => {
                    decode_raydium_clmm_swap(&bytes, ctx, is_cpi)
                }
                (Some(Dex::OrcaWhirlpool), DISC_ORCA_TRADED) => {
                    decode_orca_traded(&bytes, ctx, is_cpi)
                }
                (Some(Dex::MeteoraDlmm), DISC_METEORA_SWAP)
                | (Some(Dex::MeteoraDlmm), ANCHOR_EVENT_IX_TAG) => {
                    if let Some(k) = meteora_event_key(&bytes) {
                        if let Some(cnt) = meteora_cpi_counts.get_mut(&k) {
                            if *cnt > 0 {
                                *cnt -= 1;
                                continue;
                            }
                        }
                    }
                    decode_meteora_swap(&bytes, ctx, is_cpi)
                }
                _ => None,
            };
            if let Some(row) = decoded {
                out_swaps.push(row);
            }
        } else if let Some(b64_s) = line.strip_prefix("Program log: ray_log: ") {
            if prog_stack.last().map(|&(_, d)| d) != Some(Some(Dex::RaydiumV4)) {
                continue;
            }
            let Ok(bytes) = B64.decode(b64_s.trim()) else {
                continue;
            };
            let is_cpi = prog_stack.len() > 1;
            let Some(pool_id) = ray_v4_pools.get(ray_v4_idx).map(|s| s.as_str()) else {
                continue;
            };
            if let Some(row) = decode_raydium_v4_log(&bytes, pool_id, ctx, is_cpi) {
                ray_v4_idx += 1;
                out_swaps.push(row);
            }
        } else if let Some(rest) = line.strip_prefix("Program ") {
            if let Some(sp) = rest.find(' ') {
                let prog_id = &rest[..sp];
                if prog_id == "log:"
                    || prog_id == "data:"
                    || prog_id == "return:"
                    || prog_id == "consumed:"
                    || !(32..=44).contains(&prog_id.len())
                {
                    continue;
                }
                let tail = &rest[sp + 1..];
                if tail.starts_with("invoke [") {
                    prog_stack.push((prog_id, Dex::from_prog_str(prog_id)));
                } else if tail.starts_with("success") || tail.starts_with("failed") {
                    if let Some(pos) = prog_stack.iter().rposition(|&(pid, _)| pid == prog_id) {
                        prog_stack.truncate(pos);
                    }
                }
            }
        }
    }
}

/// Decoded SPL Token / Token-2022 Transfer or TransferChecked edge (owner-to-owner).
#[derive(Clone, Debug)]
pub struct SplTransferRow {
    pub ix_seq: u16,
    pub mint_pk: [u8; 32],
    pub from_pk: [u8; 32],
    pub to_pk: [u8; 32],
    pub amount: u64,
    pub decimals: u8,
    pub ix_kind: u8, // 0=spl_transfer, 1=spl_transfer_checked, 2=t22_transfer, 3=t22_transfer_checked
    pub is_cpi: bool,
    pub is_major: bool, // true if USDC/USDT/wSOL >= threshold
}

fn find_token_bal<'a>(
    acct_idx: u32,
    pre_bals: &'a [TokenBal<'a>],
    post_bals: &'a [TokenBal<'a>],
) -> Option<&'a TokenBal<'a>> {
    post_bals
        .iter()
        .find(|b| b.account_index == acct_idx)
        .or_else(|| pre_bals.iter().find(|b| b.account_index == acct_idx))
}

fn decode_b58_pk32(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let n = bs58::decode(s).onto(&mut out).ok()?;
    if n == 32 { Some(out) } else { None }
}

/// Extract SPL Token / Token-2022 Transfer (disc=3) or TransferChecked (disc=12).
/// Resolves owner wallet pubkeys and mint from pre/post token balances when available.
pub fn decode_spl_transfer(
    is_t22: bool,
    accs: &[u8],
    data: &[u8],
    all_keys: &[&[u8]],
    pre_bals: &[TokenBal<'_>],
    post_bals: &[TokenBal<'_>],
    min_stable_raw: u64,
    min_wsol_lamports: u64,
    is_cpi: bool,
) -> Option<SplTransferRow> {
    if data.is_empty() {
        return None;
    }
    let disc = data[0];
    let (src_i, dst_i, mint_i_opt, amount, mut decimals, ix_kind) = match disc {
        3 => {
            if data.len() < 9 || accs.len() < 2 {
                return None;
            }
            (
                accs[0] as usize,
                accs[1] as usize,
                None,
                rd_u64(data, 1),
                0u8,
                if is_t22 { 2u8 } else { 0u8 },
            )
        }
        12 => {
            if data.len() < 10 || accs.len() < 3 {
                return None;
            }
            (
                accs[0] as usize,
                accs[2] as usize,
                Some(accs[1] as usize),
                rd_u64(data, 1),
                data[9],
                if is_t22 { 3u8 } else { 1u8 },
            )
        }
        _ => return None,
    };
    if amount == 0 || src_i >= all_keys.len() || dst_i >= all_keys.len() {
        return None;
    }
    let src_bal = find_token_bal(src_i as u32, pre_bals, post_bals);
    let dst_bal = find_token_bal(dst_i as u32, pre_bals, post_bals);

    let from_pk = src_bal
        .filter(|b| !b.owner.is_empty())
        .and_then(|b| decode_b58_pk32(b.owner))
        .or_else(|| slice_to_32(all_keys[src_i]))?;
    let to_pk = dst_bal
        .filter(|b| !b.owner.is_empty())
        .and_then(|b| decode_b58_pk32(b.owner))
        .or_else(|| slice_to_32(all_keys[dst_i]))?;
    if from_pk == to_pk {
        return None;
    }

    let mint_pk = if let Some(mi) = mint_i_opt {
        if mi >= all_keys.len() {
            return None;
        }
        slice_to_32(all_keys[mi])?
    } else if let Some(b) = src_bal.or(dst_bal) {
        if !b.mint.is_empty() {
            decode_b58_pk32(b.mint)?
        } else {
            return None;
        }
    } else {
        return None;
    };

    if decimals == 0 {
        if let Some(b) = src_bal.or(dst_bal) {
            if b.has_decimals {
                decimals = b.decimals;
            }
        }
    }

    let is_major = (mint_pk == USDC_MINT_BYTES && amount >= min_stable_raw)
        || (mint_pk == USDT_MINT_BYTES && amount >= min_stable_raw)
        || (mint_pk == WSOL_MINT_BYTES && amount >= min_wsol_lamports);

    Some(SplTransferRow {
        ix_seq: 0,
        mint_pk,
        from_pk,
        to_pk,
        amount,
        decimals,
        ix_kind,
        is_cpi,
        is_major,
    })
}

/// Decoded SPL Token / Token-2022 MintTo (7), Burn (8), MintToChecked (14), BurnChecked (15).
/// Captures historical LP token mint/burn events across Raydium, Meteora, PumpSwap, Orca, etc.
#[derive(Clone, Debug)]
pub struct LpEventRow {
    pub ix_seq: u16,
    pub mint_pk: [u8; 32],
    pub owner_pk: [u8; 32],
    pub amount: u64,
    pub decimals: u8,
    pub ix_kind: u8, // 0=spl_mint, 1=spl_burn, 2=spl_mint_chk, 3=spl_burn_chk, 4=t22_mint, 5=t22_burn, 6=t22_mint_chk, 7=t22_burn_chk
    pub is_burn: bool,
    pub is_cpi: bool,
}

pub fn decode_spl_lp_event(
    is_t22: bool,
    accs: &[u8],
    data: &[u8],
    all_keys: &[&[u8]],
    pre_bals: &[TokenBal<'_>],
    post_bals: &[TokenBal<'_>],
    is_cpi: bool,
) -> Option<LpEventRow> {
    if data.is_empty() {
        return None;
    }
    let disc = data[0];
    let (mint_i, acct_i, auth_i, amount, mut decimals, base_kind, is_burn) = match disc {
        // MintTo: [mint, dest_acct, mint_authority], data: [7, amount:u64]
        7 => {
            if data.len() < 9 || accs.len() < 3 { return None; }
            (accs[0] as usize, accs[1] as usize, accs[2] as usize, rd_u64(data, 1), 0u8, 0u8, false)
        }
        // Burn: [source_acct, mint, owner/authority], data: [8, amount:u64]
        8 => {
            if data.len() < 9 || accs.len() < 3 { return None; }
            (accs[1] as usize, accs[0] as usize, accs[2] as usize, rd_u64(data, 1), 0u8, 1u8, true)
        }
        // MintToChecked: [mint, dest_acct, mint_authority], data: [14, amount:u64, decimals:u8]
        14 => {
            if data.len() < 10 || accs.len() < 3 { return None; }
            (accs[0] as usize, accs[1] as usize, accs[2] as usize, rd_u64(data, 1), data[9], 2u8, false)
        }
        // BurnChecked: [source_acct, mint, owner/authority], data: [15, amount:u64, decimals:u8]
        15 => {
            if data.len() < 10 || accs.len() < 3 { return None; }
            (accs[1] as usize, accs[0] as usize, accs[2] as usize, rd_u64(data, 1), data[9], 3u8, true)
        }
        _ => return None,
    };
    if amount == 0 || mint_i >= all_keys.len() || auth_i >= all_keys.len() {
        return None;
    }
    let mint_pk = slice_to_32(all_keys[mint_i])?;
    let bal = find_token_bal(acct_i as u32, pre_bals, post_bals);
    let owner_pk = bal
        .filter(|b| !b.owner.is_empty())
        .and_then(|b| decode_b58_pk32(b.owner))
        .or_else(|| slice_to_32(all_keys[auth_i]))?;
    if decimals == 0 {
        if let Some(b) = bal {
            if b.has_decimals {
                decimals = b.decimals;
            }
        }
    }
    Some(LpEventRow {
        ix_seq: 0,
        mint_pk,
        owner_pk,
        amount,
        decimals,
        ix_kind: base_kind + if is_t22 { 4 } else { 0 },
        is_burn,
        is_cpi,
    })
}
