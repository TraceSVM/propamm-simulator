use solana_pubkey::{pubkey, Pubkey};

use crate::ParsedPool;

pub const GOONFI_PROGRAM_ID: Pubkey = pubkey!("goonuddtQRrWqqn5nFyczVKaie28f3kDkHWkHtURSLE");

pub(crate) fn extra_fetch_accounts(pool: &ParsedPool) -> Vec<Pubkey> {
    let mut accounts = Vec::new();
    if let Some(ea) = pool.event_authority {
        accounts.push(ea);
    }
    if let Some(bf) = pool.bloom_filter {
        accounts.push(bf);
    }
    accounts
}

pub(crate) fn adjust_clock_slot(_pool_data: &[u8], slot: u64) -> u64 {
    slot
}
