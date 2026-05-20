pub mod alphaq;
pub mod bisonfi;
pub mod goonfi;
pub mod humidifi;
pub mod solfiv2;
pub mod tesserav;
pub mod zerofi;

use anyhow::Result;
pub use bisonfi::BISONFI_PROGRAM_ID;
pub use humidifi::{HUMIDIFI_PROGRAM_ID, HUMIDIFI_PROTOCOL_ACCOUNT, JITO_VOTE_ACCOUNT};
use litesvm::LiteSVM;
use solana_pubkey::Pubkey;
pub use solfiv2::SOLFIV2_PROGRAM_ID;

use crate::ParsedPool;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Humidifi,
    Bisonfi,
    SolfiV2,
    AlphaQ,
    TesseraV,
    GoonFi,
    ZeroFi,
}

impl Protocol {
    pub fn from_str_name(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "humidifi" => Some(Self::Humidifi),
            "bisonfi" => Some(Self::Bisonfi),
            "solfiv2" => Some(Self::SolfiV2),
            "alphaq" => Some(Self::AlphaQ),
            "tesserav" => Some(Self::TesseraV),
            "goonfi" => Some(Self::GoonFi),
            "zerofi" => Some(Self::ZeroFi),
            _ => None,
        }
    }

    pub fn program_id(&self) -> Pubkey {
        match self {
            Self::Humidifi => HUMIDIFI_PROGRAM_ID,
            Self::Bisonfi => BISONFI_PROGRAM_ID,
            Self::SolfiV2 => SOLFIV2_PROGRAM_ID,
            Self::AlphaQ => alphaq::ALPHAQ_PROGRAM_ID,
            Self::TesseraV => tesserav::TESSERA_V_PROGRAM_ID,
            Self::GoonFi => goonfi::GOONFI_PROGRAM_ID,
            Self::ZeroFi => zerofi::ZEROFI_PROGRAM_ID,
        }
    }

    pub fn trace_prefix(&self) -> &'static str {
        match self {
            Self::Humidifi => "9H6",
            Self::Bisonfi => "BiSo",
            Self::SolfiV2 => "SV2E",
            Self::AlphaQ => "ALPHA",
            Self::TesseraV => "TessV",
            Self::GoonFi => "goon",
            Self::ZeroFi => "ZERo",
        }
    }

    pub fn extra_fetch_accounts(&self, pool: &ParsedPool) -> Vec<Pubkey> {
        match self {
            Self::Humidifi => humidifi::extra_fetch_accounts(pool),
            Self::Bisonfi => vec![],
            Self::SolfiV2 => solfiv2::extra_fetch_accounts(pool),
            Self::AlphaQ => alphaq::extra_fetch_accounts(pool),
            Self::TesseraV => tesserav::extra_fetch_accounts(pool),
            Self::GoonFi => goonfi::extra_fetch_accounts(pool),
            Self::ZeroFi => zerofi::extra_fetch_accounts(pool),
        }
    }

    pub fn adjust_clock_slot(&self, pool_data: &[u8], slot: u64) -> u64 {
        match self {
            Self::Humidifi => humidifi::adjust_clock_slot(pool_data, slot),
            Self::Bisonfi => bisonfi::adjust_clock_slot(pool_data, slot),
            Self::SolfiV2 => solfiv2::adjust_clock_slot(pool_data, slot),
            Self::AlphaQ => alphaq::adjust_clock_slot(pool_data, slot),
            Self::TesseraV => tesserav::adjust_clock_slot(pool_data, slot),
            Self::GoonFi => goonfi::adjust_clock_slot(pool_data, slot),
            Self::ZeroFi => zerofi::adjust_clock_slot(pool_data, slot),
        }
    }

    pub fn adjust_clock_timestamp(&self, svm: &LiteSVM, pool: &ParsedPool, timestamp: i64) -> i64 {
        match self {
            Self::AlphaQ => alphaq::adjust_clock_timestamp(svm, pool, timestamp),
            _ => timestamp,
        }
    }

    pub fn post_setup(&self, svm: &mut LiteSVM, pool_id: &Pubkey) -> Result<()> {
        match self {
            Self::Bisonfi => bisonfi::post_setup(svm, pool_id),
            _ => Ok(()),
        }
    }
}
