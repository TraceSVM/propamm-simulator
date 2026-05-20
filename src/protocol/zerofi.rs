use solana_pubkey::{pubkey, Pubkey};

use crate::ParsedPool;

pub const ZEROFI_PROGRAM_ID: Pubkey = pubkey!("ZERor4xhbUycZ6gb9ntrhqscUcZmAbQDjEAtCf4hbZY");

pub(crate) fn extra_fetch_accounts(pool: &ParsedPool) -> Vec<Pubkey> {
    let mut accounts = Vec::new();
    if let Some(ea) = pool.extra_a {
        accounts.push(ea);
    }
    if let Some(eb) = pool.extra_b {
        accounts.push(eb);
    }
    accounts
}

pub(crate) fn adjust_clock_slot(_pool_data: &[u8], slot: u64) -> u64 {
    slot
}
