use litesvm::LiteSVM;
use solana_pubkey::{pubkey, Pubkey};

use crate::ParsedPool;

pub const ALPHAQ_PROGRAM_ID: Pubkey = pubkey!("ALPHAQmeA7bjrVuccPsYPiCvsi428SNwte66Srvs4pHA");

pub(crate) fn extra_fetch_accounts(pool: &ParsedPool) -> Vec<Pubkey> {
    let mut accounts = Vec::new();
    if let Some(market_state) = pool.market_state {
        accounts.push(market_state);
    }
    accounts
}

pub(crate) fn adjust_clock_slot(pool_data: &[u8], slot: u64) -> u64 {
    if pool_data.len() >= 0x68 {
        let market_slot = u64::from_le_bytes(pool_data[0x60..0x68].try_into().unwrap());
        if market_slot > 0 {
            return market_slot;
        }
    }
    slot
}

pub(crate) fn adjust_clock_timestamp(svm: &LiteSVM, pool: &ParsedPool, timestamp: i64) -> i64 {
    if let Some(market_state) = pool.market_state {
        if let Some(acc) = svm.get_account(&market_state) {
            if acc.data.len() >= 0x38 {
                let ts = i64::from_le_bytes(acc.data[0x30..0x38].try_into().unwrap());
                if ts > 0 {
                    return ts;
                }
            }
        }
    }
    timestamp
}
