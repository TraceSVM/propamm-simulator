use anyhow::Context;
use litesvm::LiteSVM;
use serde::{Deserialize, Serialize};
use solana_pubkey::Pubkey;

use crate::{constants::TOKEN_PROGRAM_ID, protocol::Protocol};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolConfig {
    #[serde(alias = "pubkey")]
    pub id: String,
    #[serde(alias = "mintA", alias = "mint0")]
    pub base_mint: String,
    #[serde(alias = "mintB", alias = "mint1")]
    pub quote_mint: String,
    #[serde(alias = "vaultA", alias = "vault0")]
    pub base_vault: String,
    #[serde(alias = "vaultB", alias = "vault1")]
    pub quote_vault: String,

    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub version: Option<String>,

    #[serde(default)]
    pub oracle: Option<String>,

    #[serde(default)]
    pub orderbook: Option<String>,

    #[serde(default)]
    pub token_program_a: Option<String>,
    #[serde(default)]
    pub token_program_b: Option<String>,

    #[serde(default)]
    pub market_state: Option<String>,

    #[serde(default)]
    pub authority: Option<String>,

    #[serde(default, alias = "eventAuthority")]
    pub event_authority: Option<String>,

    #[serde(default, alias = "bloomFilter")]
    pub bloom_filter: Option<String>,

    #[serde(default, alias = "extraA")]
    pub extra_a: Option<String>,

    #[serde(default, alias = "extraB")]
    pub extra_b: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ParsedPool {
    pub id: Pubkey,
    pub base_mint: Pubkey,
    pub quote_mint: Pubkey,
    pub base_vault: Pubkey,
    pub quote_vault: Pubkey,
    pub base_token_program: Pubkey,
    pub quote_token_program: Pubkey,
    pub oracle: Option<Pubkey>,
    pub orderbook: Option<Pubkey>,
    pub market_state: Option<Pubkey>,
    pub authority: Option<Pubkey>,
    pub event_authority: Option<Pubkey>,
    pub bloom_filter: Option<Pubkey>,
    pub extra_a: Option<Pubkey>,
    pub extra_b: Option<Pubkey>,
}

impl ParsedPool {
    pub fn from_config(config: &PoolConfig) -> anyhow::Result<Self> {
        let opt = |name: &'static str, s: Option<&str>| -> anyhow::Result<Option<Pubkey>> {
            s.map(|v| {
                v.parse()
                    .with_context(|| format!("Invalid {} pubkey", name))
            })
            .transpose()
        };

        Ok(Self {
            id: config.id.parse().context("Invalid pool ID")?,
            base_mint: config.base_mint.parse().context("Invalid base mint")?,
            quote_mint: config.quote_mint.parse().context("Invalid quote mint")?,
            base_vault: config.base_vault.parse().context("Invalid base vault")?,
            quote_vault: config.quote_vault.parse().context("Invalid quote vault")?,
            base_token_program: TOKEN_PROGRAM_ID,
            quote_token_program: TOKEN_PROGRAM_ID,
            oracle: opt("oracle", config.oracle.as_deref())?,
            orderbook: opt("orderbook", config.orderbook.as_deref())?,
            market_state: opt("market_state", config.market_state.as_deref())?,
            authority: opt("authority", config.authority.as_deref())?,
            event_authority: opt("event_authority", config.event_authority.as_deref())?,
            bloom_filter: opt("bloom_filter", config.bloom_filter.as_deref())?,
            extra_a: opt("extra_a", config.extra_a.as_deref())?,
            extra_b: opt("extra_b", config.extra_b.as_deref())?,
        })
    }

    pub fn update_token_programs(&mut self, svm: &LiteSVM) -> anyhow::Result<()> {
        let base = svm
            .get_account(&self.base_mint)
            .context("Base mint not found")?;
        let quote = svm
            .get_account(&self.quote_mint)
            .context("Quote mint not found")?;
        self.base_token_program = base.owner;
        self.quote_token_program = quote.owner;
        Ok(())
    }

    pub fn all_fetch_accounts(&self, protocol: Protocol) -> Vec<Pubkey> {
        let mut accounts = vec![
            self.id,
            self.base_vault,
            self.quote_vault,
            self.base_mint,
            self.quote_mint,
        ];
        accounts.extend(protocol.extra_fetch_accounts(self));
        accounts
    }
}

#[derive(Serialize, Deserialize)]
pub struct CachedAccountData {
    pub lamports: u64,
    pub owner: String,
    pub executable: bool,
    pub rent_epoch: u64,
    pub data: String,

    #[serde(default)]
    pub slot: Option<u64>,

    #[serde(default)]
    pub unix_timestamp: Option<i64>,
}

pub struct CachedAccountWithMeta {
    pub account: solana_account::Account,
    pub slot: Option<u64>,
    pub unix_timestamp: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct AccountDumpRoot {
    pub pubkey: Option<String>,
    pub account: Option<AccountDumpInner>,
    #[serde(flatten)]
    pub flat: Option<AccountDumpInner>,

    #[serde(default)]
    pub slot: Option<u64>,

    #[serde(default)]
    pub timestamp: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AccountDumpInner {
    pub lamports: u64,
    pub owner: String,
    pub executable: bool,
    #[serde(rename = "rentEpoch")]
    pub rent_epoch: u64,
    pub data: serde_json::Value,
}

pub struct AtomicFetchResult {
    pub accounts: Vec<(Pubkey, Option<solana_account::Account>)>,
    pub slot: u64,
    pub unix_timestamp: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapDirection {
    BaseToQuote,

    QuoteToBase,
}

impl SwapDirection {
    pub fn is_base_to_quote(&self) -> bool {
        matches!(self, SwapDirection::BaseToQuote)
    }

    pub fn label(&self) -> &'static str {
        match self {
            SwapDirection::BaseToQuote => "sell",
            SwapDirection::QuoteToBase => "buy",
        }
    }
}

#[derive(Debug, Clone)]
pub struct QuoteResult {
    pub input_amount: u64,
    pub output_amount: u64,
    pub direction: SwapDirection,
    pub success: bool,
    pub error: Option<String>,
}

impl QuoteResult {
    pub fn price_per_unit(&self) -> f64 {
        if self.input_amount > 0 && self.output_amount > 0 {
            self.output_amount as f64 / self.input_amount as f64
        } else {
            0.0
        }
    }
}
