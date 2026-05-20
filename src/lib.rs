pub mod constants;
pub mod jupiter;
pub mod protocol;
pub mod svm;
pub mod swap;
pub mod trace;
pub mod types;

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
pub use constants::*;
pub use jupiter::*;
use litesvm::LiteSVM;
pub use protocol::*;
use solana_client::rpc_client::RpcClient;
use solana_commitment_config::CommitmentConfig;
use solana_keypair::Keypair;
use solana_signer::Signer;
pub use svm::*;
pub use swap::*;
pub use types::*;

#[derive(Debug, Clone)]
pub struct SimulatorConfig {
    pub rpc_url: String,
    pub cache_dir: std::path::PathBuf,
    pub programs_dir: std::path::PathBuf,
    pub refresh_cache: bool,
}

impl Default for SimulatorConfig {
    fn default() -> Self {
        Self {
            rpc_url: "https://api.mainnet-beta.solana.com".to_string(),
            cache_dir: std::path::PathBuf::from("./account_cache"),
            programs_dir: std::path::PathBuf::from("./programs"),
            refresh_cache: false,
        }
    }
}

pub struct PoolSimulator {
    pub svm: LiteSVM,
    pub owner: Keypair,
    pub pool: ParsedPool,
    pub config: SimulatorConfig,
    pub protocol: Protocol,
}

impl PoolSimulator {
    pub fn from_pool_file(
        pool_path: &Path,
        config: SimulatorConfig,
        protocol: Protocol,
    ) -> Result<Self> {
        let pool_json = fs::read_to_string(pool_path)
            .with_context(|| format!("Failed to read pool file: {:?}", pool_path))?;
        let pool: PoolConfig =
            serde_json::from_str(&pool_json).with_context(|| "Failed to parse pool JSON")?;

        Self::from_pool(pool, config, protocol)
    }

    pub fn from_pool(
        pool: PoolConfig,
        config: SimulatorConfig,
        protocol: Protocol,
    ) -> Result<Self> {
        let mut parsed_pool = ParsedPool::from_config(&pool)?;

        fs::create_dir_all(&config.cache_dir)?;
        fs::create_dir_all(&config.programs_dir)?;

        let rpc_client =
            RpcClient::new_with_commitment(config.rpc_url.clone(), CommitmentConfig::confirmed());

        let owner = Keypair::new();

        let mut svm = create_svm();
        load_programs(&mut svm, &config.programs_dir)?;

        let pool_accounts = parsed_pool.all_fetch_accounts(protocol);

        let slot_info = if config.refresh_cache {
            get_rpc_slot_info(&rpc_client).ok()
        } else {
            None
        };
        let mut pool_slot: Option<u64> = None;
        let mut pool_timestamp: Option<i64> = None;
        for (i, pubkey) in pool_accounts.iter().enumerate() {
            let result = fetch_account(
                &rpc_client,
                pubkey,
                &config.cache_dir,
                config.refresh_cache,
                slot_info,
            )?;
            if let Some(cached) = result {
                svm.set_account(*pubkey, cached.account)?;

                if i == 0 {
                    pool_slot = cached.slot;
                    pool_timestamp = cached.unix_timestamp;
                }
            }
        }

        parsed_pool.update_token_programs(&svm)?;

        fund_account_sol(&mut svm, &owner.pubkey(), 1_000_000_000)?;

        let (mut effective_slot, mut timestamp) = match (pool_slot, pool_timestamp) {
            (Some(slot), Some(ts)) => (slot, ts),
            _ => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64;
                (now as u64, now)
            }
        };
        if let Some(pool_account) = svm.get_account(&parsed_pool.id) {
            effective_slot = protocol.adjust_clock_slot(&pool_account.data, effective_slot);
        }
        timestamp = protocol.adjust_clock_timestamp(&svm, &parsed_pool, timestamp);
        set_svm_clock(&mut svm, effective_slot, timestamp);

        protocol.post_setup(&mut svm, &parsed_pool.id)?;

        crate::jupiter::set_jup_use_native_dest(true);

        Ok(Self {
            svm,
            owner,
            pool: parsed_pool,
            config,
            protocol,
        })
    }

    pub fn get_quote(
        &mut self,
        input_amount: u64,
        direction: SwapDirection,
        trace: bool,
        trace_dir: &PathBuf,
        extra_accounts: &[solana_instruction::AccountMeta],
    ) -> QuoteResult {
        let is_b2q = direction.is_base_to_quote();
        let (in_mint, out_mint, in_token_program, out_token_program) = if is_b2q {
            (
                self.pool.base_mint,
                self.pool.quote_mint,
                self.pool.base_token_program,
                self.pool.quote_token_program,
            )
        } else {
            (
                self.pool.quote_mint,
                self.pool.base_mint,
                self.pool.quote_token_program,
                self.pool.base_token_program,
            )
        };

        let owner_in_ata = get_associated_token_address(&self.owner.pubkey(), &in_mint);
        let owner_out_ata = get_associated_token_address(&self.owner.pubkey(), &out_mint);

        let mut snapshot_keys = vec![
            self.pool.id,
            self.pool.base_vault,
            self.pool.quote_vault,
            owner_in_ata,
            owner_out_ata,
        ];
        snapshot_keys.extend(self.protocol.extra_fetch_accounts(&self.pool));
        let snapshot = snapshot_accounts(&self.svm, &snapshot_keys);

        let initial_balance = input_amount.saturating_mul(1000).max(1_000_000_000_000);
        if let Err(e) = setup_owner_token_account(
            &mut self.svm,
            &self.owner.pubkey(),
            &in_mint,
            &in_token_program,
            initial_balance,
        ) {
            restore_accounts(&mut self.svm, &snapshot);
            return QuoteResult {
                input_amount,
                output_amount: 0,
                direction,
                success: false,
                error: Some(format!("Failed to setup input token account: {}", e)),
            };
        }
        if let Err(e) = setup_owner_token_account(
            &mut self.svm,
            &self.owner.pubkey(),
            &out_mint,
            &out_token_program,
            0,
        ) {
            restore_accounts(&mut self.svm, &snapshot);
            return QuoteResult {
                input_amount,
                output_amount: 0,
                direction,
                success: false,
                error: Some(format!("Failed to setup output token account: {}", e)),
            };
        }

        let pre_balance = get_token_balance(&self.svm, &owner_out_ata);

        let result = execute_swap(
            &mut self.svm,
            &self.owner,
            input_amount,
            is_b2q,
            &self.pool,
            trace,
            trace_dir,
            self.protocol,
            extra_accounts,
            None,
        );

        let (output_amount, success, error) = match result {
            Ok(_) => {
                let post_balance_other = get_token_balance(&self.svm, &owner_in_ata);
                let post_balance = get_token_balance(&self.svm, &owner_out_ata);
                println!(
                    "Post-swap balances - Input: {}, Output: {}",
                    post_balance_other, post_balance
                );
                println!("Pre-swap output balance: {}", pre_balance);
                (post_balance.saturating_sub(pre_balance), true, None)
            }
            Err(e) => (0, false, Some(e.to_string())),
        };
        println!(
            "Quote result - Input: {}, Output: {}, Success: {}, Error: {:?}",
            input_amount, output_amount, success, error
        );

        restore_accounts(&mut self.svm, &snapshot);

        QuoteResult {
            input_amount,
            output_amount,
            direction,
            success,
            error,
        }
    }

    pub fn get_quotes(
        &mut self,
        amounts: &[u64],
        direction: SwapDirection,
        trace: bool,
        trace_dir: &PathBuf,
        extra_accounts: &[solana_instruction::AccountMeta],
    ) -> Vec<QuoteResult> {
        amounts
            .iter()
            .map(|&amount| self.get_quote(amount, direction, trace, trace_dir, extra_accounts))
            .collect()
    }
}

pub fn generate_linear_amounts(min: u64, max: u64, num_points: usize) -> Vec<u64> {
    if num_points <= 1 {
        return vec![min];
    }
    let step = (max - min) / (num_points - 1) as u64;
    (0..num_points).map(|i| min + step * i as u64).collect()
}

pub fn generate_log_amounts(min: u64, max: u64, num_points: usize) -> Vec<u64> {
    if num_points <= 1 {
        return vec![min];
    }
    if min == 0 {
        return generate_linear_amounts(1, max, num_points);
    }

    let log_min = (min as f64).ln();
    let log_max = (max as f64).ln();
    let step = (log_max - log_min) / (num_points - 1) as f64;

    (0..num_points)
        .map(|i| (log_min + step * i as f64).exp().round() as u64)
        .collect()
}

pub fn generate_multi_range_amounts(ranges: &[(u64, u64, usize)]) -> Vec<u64> {
    let mut amounts: Vec<u64> = ranges
        .iter()
        .flat_map(|&(min, max, n)| generate_log_amounts(min, max, n))
        .collect();

    amounts.sort_unstable();
    amounts.dedup();
    amounts
}

pub fn generate_sol_usdc_amounts_sol_input() -> Vec<u64> {
    let ranges = [
        (100_000, 10_000_000, 50),
        (10_000_000, 1_000_000_000, 100),
        (1_000_000_000, 100_000_000_000, 100),
        (100_000_000_000, 10_000_000_000_000, 50),
    ];
    generate_multi_range_amounts(&ranges)
}

pub fn generate_sol_usdc_amounts_usdc_input() -> Vec<u64> {
    let ranges = [
        (10_000, 1_000_000, 50),
        (1_000_000, 100_000_000, 100),
        (100_000_000, 10_000_000_000, 100),
        (10_000_000_000, 1_000_000_000_000, 50),
    ];
    generate_multi_range_amounts(&ranges)
}
