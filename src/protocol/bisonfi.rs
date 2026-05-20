use anyhow::Result;
use litesvm::LiteSVM;
use solana_pubkey::{pubkey, Pubkey};

pub const BISONFI_PROGRAM_ID: Pubkey = pubkey!("BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi");

pub(crate) fn adjust_clock_slot(pool_data: &[u8], slot: u64) -> u64 {
    if pool_data.len() >= 0x50 && &pool_data[0..8] == b"POOLSTAT" {
        let internal_slot = u64::from_le_bytes(pool_data[0x48..0x50].try_into().unwrap());
        if internal_slot > slot {
            return internal_slot;
        }
    }
    slot
}

pub(crate) fn post_setup(svm: &mut LiteSVM, pool_id: &Pubkey) -> Result<()> {
    if let Some(mut pool_acc) = svm.get_account(pool_id) {
        let pool_data = pool_acc.data.as_mut_slice();
        if pool_data.len() < 0x2D8 {
            return Ok(());
        }

        let mut cleared = false;
        for offset in (0x2B8..0x2D8).step_by(4) {
            let entry = &pool_data[offset..offset + 4];
            if entry != [0u8; 4] {
                println!("  Blacklist 0x{:03X}: {:02x?} (cleared)", offset, entry);
                pool_data[offset..offset + 4].fill(0);
                cleared = true;
            }
        }
        if cleared {
            svm.set_account(*pool_id, pool_acc)?;
        }
    }
    Ok(())
}
