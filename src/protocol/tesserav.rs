use solana_pubkey::{pubkey, Pubkey};

use crate::ParsedPool;

pub const TESSERA_V_PROGRAM_ID: Pubkey = pubkey!("TessVdML9pBGgG9yGks7o4HewRaXVAMuoVj4x83GLQH");

pub(crate) fn extra_fetch_accounts(pool: &ParsedPool) -> Vec<Pubkey> {
    let mut accounts = Vec::new();
    if let Some(authority) = pool.authority {
        accounts.push(authority);
    }
    accounts
}

pub(crate) fn adjust_clock_slot(pool_data: &[u8], _slot: u64) -> u64 {
    if pool_data.len() >= 0x80 {
        let internal_slot = u64::from_le_bytes(pool_data[0x78..0x80].try_into().unwrap());
        if internal_slot > 0 {
            return internal_slot;
        }
    }
    _slot
}
