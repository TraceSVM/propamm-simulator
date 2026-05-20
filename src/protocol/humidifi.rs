use solana_pubkey::{pubkey, Pubkey};

use crate::ParsedPool;

pub const HUMIDIFI_PROGRAM_ID: Pubkey = pubkey!("9H6tua7jkLhdm3w8BvgpTn5LZNU7g4ZynDmCiNN3q6Rp");
pub const HUMIDIFI_PROTOCOL_ACCOUNT: Pubkey =
    pubkey!("EpiwQiuoACjuzdCVKJMtbNMMTaXDHTQkHTT4ku169EQY");
pub const JITO_VOTE_ACCOUNT: Pubkey = pubkey!("J1to1yufRnoWn81KYg1XkTWzmKjnYSnmE2VY8DGUJ9Qv");

const LAST_UPDATE_SLOT_XOR_KEY: u64 = 0x6E9DE2B30B19F1EA;

pub(crate) fn adjust_clock_slot(pool_data: &[u8], _slot: u64) -> u64 {
    if pool_data.len() >= 0x270 {
        let raw = u64::from_le_bytes(pool_data[0x268..0x270].try_into().unwrap());
        let last_update_slot = raw ^ LAST_UPDATE_SLOT_XOR_KEY;
        println!(
            "  Humidifi: warping clock to last_update_slot={}",
            last_update_slot
        );
        last_update_slot
    } else {
        _slot
    }
}

pub(crate) fn extra_fetch_accounts(_pool: &ParsedPool) -> Vec<Pubkey> {
    vec![HUMIDIFI_PROTOCOL_ACCOUNT, JITO_VOTE_ACCOUNT]
}
