use solana_pubkey::{pubkey, Pubkey};

use crate::ParsedPool;

pub const SOLFIV2_PROGRAM_ID: Pubkey = pubkey!("SV2EYYJyRz2YhfXwXnhNAevDEui5Q6yrfyo13WtupPF");

pub(crate) fn extra_fetch_accounts(pool: &ParsedPool) -> Vec<Pubkey> {
    let mut accounts = Vec::new();
    if let Some(oracle) = pool.oracle {
        accounts.push(oracle);
    }
    if let Some(orderbook) = pool.orderbook {
        accounts.push(orderbook);
    }
    accounts
}

pub(crate) fn adjust_clock_slot(pool_data: &[u8], slot: u64) -> u64 {
    if pool_data.len() >= 0x18 {
        let last_slot = u64::from_le_bytes(pool_data[0x10..0x18].try_into().unwrap());
        if last_slot > slot {
            return last_slot;
        }
    }
    slot
}
