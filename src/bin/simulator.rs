use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Write as IoWrite},
    path::PathBuf,
};

use anyhow::{Context, Result};
use clap::Parser;
use humidifi_simulator::*;
use solana_client::rpc_client::RpcClient;
use solana_commitment_config::CommitmentConfig;

#[derive(Parser, Debug)]
#[command(name = "pool-simulator")]
#[command(about = "Generate swap quotes for AMM pools using on-chain LiteSVM simulation")]
struct Args {
    #[arg(short, long)]
    pool: PathBuf,

    #[arg(short, long, default_value = "quotes.csv")]
    output: PathBuf,

    #[arg(long, default_value = "10000000")]
    min_amount: u64,

    #[arg(long, default_value = "10000000000")]
    max_amount: u64,

    #[arg(long, default_value = "100")]
    num_points: usize,

    #[arg(long)]
    input_mint: String,

    #[arg(long, default_value = "https://api.mainnet-beta.solana.com")]
    rpc_url: String,

    #[arg(long, default_value = "false")]
    refresh: bool,

    #[arg(long, default_value = "./account_cache")]
    cache_dir: PathBuf,

    #[arg(long, default_value = "./programs")]
    programs_dir: PathBuf,

    #[arg(long)]
    accounts_dir: Option<PathBuf>,

    #[arg(long, default_value = "false")]
    refetch_rpc: bool,

    #[arg(long, default_value = "false")]
    trace: bool,

    #[arg(long, default_value = "./traces")]
    trace_dir: PathBuf,

    #[arg(long, default_value = "humidifi")]
    protocol: String,

    #[arg(long)]
    input_csv: Option<PathBuf>,

    #[arg(long, default_value = "0")]
    humidifi_swap_id: u64,

    #[arg(long)]
    clock_slot: Option<u64>,

    #[arg(long)]
    keypair: Option<PathBuf>,

    #[arg(long, default_value = "false")]
    separate_fee_payer: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();

    let protocol = Protocol::from_str_name(&args.protocol).ok_or_else(|| {
        anyhow::anyhow!(
            "Unknown protocol: '{}'. Supported: humidifi, bisonfi, solfiv2, alphaq, tesserav, goonfi, zerofi",
            args.protocol
        )
    })?;

    println!("Quote Simulator (LiteSVM On-Chain Simulation, Jupiter v6)");
    println!("Protocol: {:?}", protocol);
    println!("Pool file: {:?}", args.pool);
    println!("RPC URL: {}", args.rpc_url);

    let pool_json = fs::read_to_string(&args.pool)
        .with_context(|| format!("Failed to read pool file: {:?}", args.pool))?;
    let pool_config: PoolConfig =
        serde_json::from_str(&pool_json).with_context(|| "Failed to parse pool JSON")?;
    let mut pool = ParsedPool::from_config(&pool_config)?;

    println!("Pool ID: {}", pool.id);
    println!("Base Mint: {}", pool.base_mint);
    println!("Quote Mint: {}", pool.quote_mint);
    println!("Base Vault: {}", pool.base_vault);
    println!("Quote Vault: {}", pool.quote_vault);
    if let Some(ref o) = pool.oracle {
        println!("Oracle: {}", o);
    }
    if let Some(ref o) = pool.orderbook {
        println!("Orderbook: {}", o);
    }

    let input_mint: solana_pubkey::Pubkey = args
        .input_mint
        .parse()
        .with_context(|| format!("Invalid input mint: {}", args.input_mint))?;

    let is_base_to_quote = input_mint == pool.base_mint;
    println!(
        "Swap direction: {} -> {}",
        if is_base_to_quote { "base" } else { "quote" },
        if is_base_to_quote { "quote" } else { "base" }
    );

    fs::create_dir_all(&args.cache_dir)?;
    fs::create_dir_all(&args.programs_dir)?;

    let rpc_client =
        RpcClient::new_with_commitment(args.rpc_url.clone(), CommitmentConfig::confirmed());

    let owner = if let Some(ref kp_path) = args.keypair {
        let kp_data = fs::read_to_string(kp_path)
            .with_context(|| format!("Failed to read keypair: {:?}", kp_path))?;
        let kp_bytes: Vec<u8> =
            serde_json::from_str(&kp_data).with_context(|| "Invalid keypair JSON")?;
        let secret: [u8; 32] = kp_bytes[..32]
            .try_into()
            .map_err(|_| anyhow::anyhow!("Keypair must be at least 32 bytes"))?;
        println!(
            "\nOwner pubkey: {} (from {:?})",
            solana_signer::Signer::pubkey(&solana_keypair::Keypair::new_from_array(secret)),
            kp_path
        );
        solana_keypair::Keypair::new_from_array(secret)
    } else {
        let kp = solana_keypair::Keypair::new();
        println!(
            "\nOwner pubkey: {} (random)",
            solana_signer::Signer::pubkey(&kp)
        );
        kp
    };

    println!("\nInitializing LiteSVM...");
    let mut svm = create_svm();
    load_programs(&mut svm, &args.programs_dir)?;

    let pool_accounts = pool.all_fetch_accounts(protocol);

    let mut rpc_slot: Option<u64> = None;
    let mut rpc_timestamp: Option<i64> = None;

    if args.refetch_rpc {
        println!("\nRefetching accounts atomically from RPC...");
        let fetch_result = fetch_accounts_atomic(&rpc_client, &pool_accounts, &args.cache_dir)?;
        rpc_slot = Some(fetch_result.slot);
        rpc_timestamp = Some(fetch_result.unix_timestamp);

        for (pubkey, account_opt) in fetch_result.accounts {
            if let Some(acc) = account_opt {
                svm.set_account(pubkey, acc)?;
            }
        }
    } else if let Some(ref accounts_dir) = args.accounts_dir {
        println!("\nLoading accounts from directory: {:?}", accounts_dir);
        load_all_accounts(&mut svm, accounts_dir)?;
    } else {
        println!("\nFetching accounts from RPC (with cache)...");
        let slot_info = if args.refresh {
            get_rpc_slot_info(&rpc_client).ok()
        } else {
            None
        };
        for (i, pubkey) in pool_accounts.iter().enumerate() {
            let result = fetch_account(
                &rpc_client,
                pubkey,
                &args.cache_dir,
                args.refresh,
                slot_info,
            )?;
            if let Some(cached) = result {
                svm.set_account(*pubkey, cached.account)?;
                if i == 0 {
                    if let (Some(s), Some(t)) = (cached.slot, cached.unix_timestamp) {
                        rpc_slot = Some(s);
                        rpc_timestamp = Some(t);
                    }
                }
                println!(
                    "  Loaded account: {} (cached slot: {:?})",
                    pubkey, cached.slot
                );
            }
        }
    }

    pool.update_token_programs(&svm)?;

    let (in_mint, out_mint) = if is_base_to_quote {
        (pool.base_mint, pool.quote_mint)
    } else {
        (pool.quote_mint, pool.base_mint)
    };
    let in_token_program = if is_base_to_quote {
        pool.base_token_program
    } else {
        pool.quote_token_program
    };
    let out_token_program = if is_base_to_quote {
        pool.quote_token_program
    } else {
        pool.base_token_program
    };

    let owner_in_ata =
        get_associated_token_address(&solana_signer::Signer::pubkey(&owner), &in_mint);
    let owner_out_ata =
        get_associated_token_address(&solana_signer::Signer::pubkey(&owner), &out_mint);

    let input_amounts = if let Some(ref csv_path) = args.input_csv {
        let file = File::open(csv_path)
            .with_context(|| format!("Failed to open input CSV: {:?}", csv_path))?;
        let reader = BufReader::new(file);
        let mut amounts = Vec::new();
        for (line_num, line) in reader.lines().enumerate() {
            let line = line?;
            let trimmed = line.trim();
            if line_num == 0 || trimmed.is_empty() {
                continue;
            }
            let first_field = trimmed.split(',').next().unwrap_or("");
            let amount: u64 = first_field.parse().with_context(|| {
                format!(
                    "Invalid input_amount on line {}: '{}'",
                    line_num + 1,
                    first_field
                )
            })?;
            amounts.push(amount);
        }
        anyhow::ensure!(!amounts.is_empty(), "Input CSV has no data rows");
        println!(
            "\nLoaded {} input amounts from {:?}",
            amounts.len(),
            csv_path
        );
        amounts
    } else {
        generate_linear_amounts(args.min_amount, args.max_amount, args.num_points)
    };

    let max_input = input_amounts
        .iter()
        .copied()
        .max()
        .unwrap_or(args.max_amount);

    let initial_balance = max_input.saturating_mul(10).max(1_000_000_000);
    setup_owner_token_account(
        &mut svm,
        &solana_signer::Signer::pubkey(&owner),
        &in_mint,
        &in_token_program,
        initial_balance,
    )?;
    setup_owner_token_account(
        &mut svm,
        &solana_signer::Signer::pubkey(&owner),
        &out_mint,
        &out_token_program,
        0,
    )?;

    let fee_payer_kp = if args.separate_fee_payer {
        let kp = solana_keypair::Keypair::new();
        println!("Separate fee payer: {}", solana_signer::Signer::pubkey(&kp));
        fund_account_sol(&mut svm, &solana_signer::Signer::pubkey(&kp), 1_000_000_000)?;
        Some(kp)
    } else {
        None
    };

    fund_account_sol(
        &mut svm,
        &solana_signer::Signer::pubkey(&owner),
        1_000_000_000,
    )?;

    let (mut effective_slot, mut timestamp) = match (rpc_slot, rpc_timestamp) {
        (Some(slot), Some(ts)) => (slot, ts),
        _ => {
            eprintln!("\nWarning: No cached slot/timestamp found. Using system time as fallback.");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            (now as u64, now)
        }
    };
    if let Some(pool_account) = svm.get_account(&pool.id) {
        effective_slot = protocol.adjust_clock_slot(&pool_account.data, effective_slot);
    }
    timestamp = protocol.adjust_clock_timestamp(&svm, &pool, timestamp);
    if let Some(override_slot) = args.clock_slot {
        println!(
            "  Clock slot override: {} -> {}",
            effective_slot, override_slot
        );
        effective_slot = override_slot;
    }
    println!(
        "\nSetting LiteSVM clock: slot={}, timestamp={}",
        effective_slot, timestamp
    );
    set_svm_clock(&mut svm, effective_slot, timestamp);

    protocol.post_setup(&mut svm, &pool.id)?;

    humidifi_simulator::set_jup_use_native_dest(true);

    if matches!(protocol, Protocol::Humidifi) {
        humidifi_simulator::set_humidifi_swap_id(args.humidifi_swap_id);
    }

    let mut csv_file = File::create(&args.output)
        .with_context(|| format!("Failed to create output file: {:?}", args.output))?;
    writeln!(csv_file, "input_amount,output_amount,price_per_unit")?;

    let num_quotes = input_amounts.len();
    println!("\nGenerating {} quotes via Jupiter v6...", num_quotes);

    let mut snapshot_keys = vec![
        pool.id,
        pool.base_vault,
        pool.quote_vault,
        owner_in_ata,
        owner_out_ata,
    ];
    snapshot_keys.extend(protocol.extra_fetch_accounts(&pool));

    for (i, &input_amount) in input_amounts.iter().enumerate() {
        let snapshot = snapshot_accounts(&svm, &snapshot_keys);

        setup_owner_token_account(
            &mut svm,
            &solana_signer::Signer::pubkey(&owner),
            &in_mint,
            &in_token_program,
            input_amount,
        )?;
        setup_owner_token_account(
            &mut svm,
            &solana_signer::Signer::pubkey(&owner),
            &out_mint,
            &out_token_program,
            0,
        )?;

        let pre_balance = get_token_balance(&svm, &owner_out_ata);

        let swap_result = execute_swap(
            &mut svm,
            &owner,
            input_amount,
            is_base_to_quote,
            &pool,
            args.trace,
            &args.trace_dir,
            protocol,
            &[],
            fee_payer_kp.as_ref(),
        );

        let output_amount = match swap_result {
            Ok(_) => {
                let post_balance = get_token_balance(&svm, &owner_out_ata);
                let post_in_balance = get_token_balance(&svm, &owner_in_ata);
                println!(
                    "  pre_out={}, post_out={}, pre_in={} post_in={}, out_ata={}, in_ata={}",
                    pre_balance,
                    post_balance,
                    pre_balance,
                    post_in_balance,
                    owner_out_ata,
                    owner_in_ata
                );
                post_balance.saturating_sub(pre_balance)
            }
            Err(e) => {
                eprintln!("  Swap failed for input {}: {:?}", input_amount, e);
                0
            }
        };

        restore_accounts(&mut svm, &snapshot);

        let price_per_unit = if input_amount > 0 && output_amount > 0 {
            output_amount as f64 / input_amount as f64
        } else {
            0.0
        };

        writeln!(
            csv_file,
            "{},{},{:.10}",
            input_amount, output_amount, price_per_unit
        )?;

        if (i + 1) % 10 == 0 || i == 0 {
            println!(
                "Progress: {}/{} - Input: {}, Output: {}",
                i + 1,
                num_quotes,
                input_amount,
                output_amount
            );
        }
    }

    println!("\nSimulation complete!");
    println!("Results written to: {:?}", args.output);

    Ok(())
}
