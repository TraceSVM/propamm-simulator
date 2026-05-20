use std::{fs, path::Path, str::FromStr};

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_client::rpc_client::RpcClient;
use solana_pubkey::Pubkey;
use solana_sysvar::{clock::Clock, last_restart_slot::LastRestartSlot};
use walkdir::WalkDir;

use crate::{constants::*, types::*};

pub fn create_svm() -> LiteSVM {
    LiteSVM::new()
        .with_sysvars()
        .with_default_programs()
        .with_builtins()
}

fn read_program_bytes_from_disk(programs_dir: &Path) -> Result<Vec<(Pubkey, Vec<u8>)>> {
    let mut out = Vec::new();
    if !programs_dir.exists() {
        return Ok(out);
    }
    for entry in WalkDir::new(programs_dir)
        .max_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("so") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow!("invalid program filename: {:?}", path))?;
        let program_id = Pubkey::from_str(stem)
            .with_context(|| format!("invalid program pubkey (filename): {stem}"))?;
        let bytes = fs::read(path).with_context(|| format!("reading {:?}", path))?;
        out.push((program_id, bytes));
    }
    Ok(out)
}

fn cached_programs(programs_dir: &Path) -> Result<&'static [(Pubkey, Vec<u8>)]> {
    use std::{
        collections::HashMap,
        path::PathBuf,
        sync::{Mutex, OnceLock},
    };

    static CACHE: OnceLock<Mutex<HashMap<PathBuf, &'static [(Pubkey, Vec<u8>)]>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = programs_dir.to_path_buf();
    {
        let guard = cache.lock().unwrap();
        if let Some(slice) = guard.get(&key) {
            return Ok(slice);
        }
    }
    let loaded = read_program_bytes_from_disk(programs_dir)?;

    let leaked: &'static [(Pubkey, Vec<u8>)] = Box::leak(loaded.into_boxed_slice());
    let mut guard = cache.lock().unwrap();
    Ok(*guard.entry(key).or_insert(leaked))
}

pub fn load_programs(svm: &mut LiteSVM, programs_dir: &Path) -> Result<()> {
    let entries = match cached_programs(programs_dir) {
        Ok(s) => s,
        Err(e) => {
            if !programs_dir.exists() {
                println!("Programs directory not found, skipping program loading");
                return Ok(());
            }
            return Err(e);
        }
    };
    for (program_id, bytes) in entries {
        svm.add_program(*program_id, bytes)
            .with_context(|| format!("add_program failed for {program_id}"))?;
    }
    Ok(())
}

pub fn load_all_accounts(svm: &mut LiteSVM, dir: &Path) -> Result<()> {
    if !dir.exists() {
        return Err(anyhow!("Accounts directory does not exist: {:?}", dir));
    }

    let mut count = 0;
    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let file =
            fs::read_to_string(path).with_context(|| format!("reading account dump {:?}", path))?;
        let parsed: AccountDumpRoot =
            serde_json::from_str(&file).with_context(|| format!("parsing {:?}", path))?;

        let pubkey = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| Pubkey::from_str(s).ok())
            .or_else(|| {
                parsed
                    .pubkey
                    .as_deref()
                    .and_then(|s| Pubkey::from_str(s).ok())
            })
            .ok_or_else(|| anyhow!("could not infer pubkey for {:?}", path))?;

        let acc = parsed
            .account
            .or(parsed.flat)
            .ok_or_else(|| anyhow!("no `account` field found in {:?}", path))?;

        let data_bytes = decode_account_data_field(&acc.data)
            .with_context(|| format!("decoding `data` for {:?}", path))?;
        let owner =
            Pubkey::from_str(&acc.owner).with_context(|| format!("invalid owner in {:?}", path))?;

        svm.set_account(
            pubkey,
            Account {
                lamports: acc.lamports,
                data: data_bytes,
                owner,
                executable: acc.executable,
                rent_epoch: acc.rent_epoch,
            },
        )
        .with_context(|| format!("set_account failed for {:?}", path))?;

        count += 1;
    }

    println!("  Loaded {} accounts from {:?}", count, dir);
    Ok(())
}

fn decode_account_data_field(v: &serde_json::Value) -> Result<Vec<u8>> {
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("`data` must be [blob, encoding]"))?;
    let blob = arr
        .get(0)
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("`data[0]` missing"))?;
    let enc = arr.get(1).and_then(|x| x.as_str()).unwrap_or("base64");

    match enc {
        "base64" => Ok(STANDARD.decode(blob)?),
        "base58" => Ok(bs58::decode(blob).into_vec()?),
        _ => Err(anyhow!("unknown encoding: {enc}")),
    }
}

pub fn fetch_account(
    rpc_client: &RpcClient,
    pubkey: &Pubkey,
    cache_dir: &Path,
    force_refresh: bool,
    rpc_slot_info: Option<(u64, i64)>,
) -> Result<Option<CachedAccountWithMeta>> {
    let cache_file = cache_dir.join(format!("{}.json", pubkey));

    if !force_refresh && cache_file.exists() {
        if let Ok(cached) = load_account_from_cache(&cache_file) {
            return Ok(Some(cached));
        }
    }

    match rpc_client.get_account(pubkey) {
        Ok(account) => {
            let (slot, ts) = rpc_slot_info.unzip();
            save_account_to_cache(&cache_file, &account, slot, ts)?;
            Ok(Some(CachedAccountWithMeta {
                account,
                slot,
                unix_timestamp: ts,
            }))
        }
        Err(e) => {
            if e.to_string().contains("AccountNotFound") {
                Ok(None)
            } else {
                Err(anyhow!("Failed to fetch account {}: {}", pubkey, e))
            }
        }
    }
}

pub fn get_rpc_slot_info(rpc_client: &RpcClient) -> Result<(u64, i64)> {
    let slot = rpc_client
        .get_slot()
        .with_context(|| "Failed to get current slot from RPC")?;
    let unix_timestamp = rpc_client
        .get_block_time(slot)
        .with_context(|| format!("Failed to get block time for slot {}", slot))?;
    Ok((slot, unix_timestamp))
}

pub fn fetch_accounts_atomic(
    rpc_client: &RpcClient,
    pubkeys: &[Pubkey],
    cache_dir: &Path,
) -> Result<AtomicFetchResult> {
    println!("Fetching {} accounts atomically from RPC...", pubkeys.len());

    let response = rpc_client
        .get_multiple_accounts_with_commitment(pubkeys, rpc_client.commitment())
        .with_context(|| "Failed to fetch accounts from RPC")?;

    let slot = response.context.slot;
    println!("  RPC context slot: {}", slot);

    let unix_timestamp = rpc_client
        .get_block_time(slot)
        .with_context(|| format!("Failed to get block time for slot {}", slot))?;
    println!("  RPC unix_timestamp: {} (slot {})", unix_timestamp, slot);

    let accounts = response.value;

    let mut results = Vec::with_capacity(pubkeys.len());

    for (pubkey, account_opt) in pubkeys.iter().zip(accounts.into_iter()) {
        if let Some(ref account) = account_opt {
            let cache_file = cache_dir.join(format!("{}.json", pubkey));
            if let Err(e) =
                save_account_to_cache(&cache_file, account, Some(slot), Some(unix_timestamp))
            {
                eprintln!("  Warning: Could not cache account {}: {}", pubkey, e);
            } else {
                println!(
                    "  Fetched and cached: {} ({} bytes)",
                    pubkey,
                    account.data.len()
                );
            }
        } else {
            println!("  Account not found: {}", pubkey);
        }
        results.push((*pubkey, account_opt));
    }

    Ok(AtomicFetchResult {
        accounts: results,
        slot,
        unix_timestamp,
    })
}

fn load_account_from_cache(path: &Path) -> Result<CachedAccountWithMeta> {
    let content = fs::read_to_string(path)?;
    let cached: CachedAccountData = serde_json::from_str(&content)?;
    let data = STANDARD.decode(&cached.data)?;
    let owner = Pubkey::from_str(&cached.owner)?;
    Ok(CachedAccountWithMeta {
        account: Account {
            lamports: cached.lamports,
            data,
            owner,
            executable: cached.executable,
            rent_epoch: cached.rent_epoch,
        },
        slot: cached.slot,
        unix_timestamp: cached.unix_timestamp,
    })
}

fn save_account_to_cache(
    path: &Path,
    account: &Account,
    slot: Option<u64>,
    unix_timestamp: Option<i64>,
) -> Result<()> {
    let cached = CachedAccountData {
        lamports: account.lamports,
        owner: account.owner.to_string(),
        executable: account.executable,
        rent_epoch: account.rent_epoch,
        data: STANDARD.encode(&account.data),
        slot,
        unix_timestamp,
    };
    let json = serde_json::to_string_pretty(&cached)?;
    fs::write(path, json)?;
    Ok(())
}

pub fn get_associated_token_address(wallet: &Pubkey, mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[wallet.as_ref(), TOKEN_PROGRAM_ID.as_ref(), mint.as_ref()],
        &ASSOCIATED_TOKEN_PROGRAM_ID,
    )
    .0
}

fn aux_seed_for_mint(mint_bytes: &[u8; 32]) -> [u8; 16] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        let b = mint_bytes[i];
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
        i += 1;
    }
    out
}

pub fn get_aux_token_address(wallet: &Pubkey, mint: &Pubkey) -> Pubkey {
    let seed_bytes = aux_seed_for_mint(&mint.to_bytes());
    let seed = std::str::from_utf8(&seed_bytes)
        .expect("aux seed is hex-only ASCII and therefore valid UTF-8");
    Pubkey::create_with_seed(wallet, seed, &TOKEN_PROGRAM_ID)
        .expect("aux seed length (32) is within Pubkey::MAX_SEED_LEN")
}

fn build_token_account_data(owner: &Pubkey, mint: &Pubkey, amount: u64) -> Vec<u8> {
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(mint.as_ref());
    data[32..64].copy_from_slice(owner.as_ref());
    data[64..72].copy_from_slice(&amount.to_le_bytes());
    data[72] = 0;
    data[108] = 1;
    data[109] = 0;
    data[121..129].copy_from_slice(&0u64.to_le_bytes());
    data[129] = 0;
    data
}

pub fn setup_owner_token_account(
    svm: &mut LiteSVM,
    owner: &Pubkey,
    mint: &Pubkey,
    token_program: &Pubkey,
    amount: u64,
) -> Result<()> {
    let ata = get_associated_token_address(owner, mint);
    let account = Account {
        lamports: 2_039_280,
        data: build_token_account_data(owner, mint, amount),
        owner: *token_program,
        executable: false,
        rent_epoch: 0,
    };
    svm.set_account(ata, account)?;
    Ok(())
}

pub fn setup_owner_aux_token_account(
    svm: &mut LiteSVM,
    owner: &Pubkey,
    mint: &Pubkey,
    token_program: &Pubkey,
    amount: u64,
) -> Result<()> {
    let aux = get_aux_token_address(owner, mint);
    let account = Account {
        lamports: 2_039_280,
        data: build_token_account_data(owner, mint, amount),
        owner: *token_program,
        executable: false,
        rent_epoch: 0,
    };
    svm.set_account(aux, account)?;
    Ok(())
}

pub fn get_token_balance(svm: &LiteSVM, token_account: &Pubkey) -> u64 {
    svm.get_account(token_account)
        .map(|acc| {
            if acc.data.len() >= 72 {
                u64::from_le_bytes(acc.data[64..72].try_into().unwrap())
            } else {
                0
            }
        })
        .unwrap_or(0)
}

pub fn snapshot_accounts(svm: &LiteSVM, pubkeys: &[Pubkey]) -> Vec<(Pubkey, Option<Account>)> {
    pubkeys
        .iter()
        .map(|pk| (*pk, svm.get_account(pk)))
        .collect()
}

pub fn restore_accounts(svm: &mut LiteSVM, snapshot: &[(Pubkey, Option<Account>)]) {
    for (pubkey, account_opt) in snapshot {
        if let Some(account) = account_opt {
            let _ = svm.set_account(*pubkey, account.clone());
        }
    }
}

pub fn fund_account_sol(svm: &mut LiteSVM, pubkey: &Pubkey, lamports: u64) -> Result<()> {
    let account = Account {
        lamports,
        data: vec![],
        owner: SYSTEM_PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    };
    svm.set_account(*pubkey, account)?;
    Ok(())
}

pub fn set_svm_clock(svm: &mut LiteSVM, slot: u64, timestamp: i64) {
    const SLOTS_PER_EPOCH: u64 = 432_000;
    const FIRST_NORMAL_EPOCH: u64 = 14;
    const FIRST_NORMAL_SLOT: u64 = 524_256;

    svm.warp_to_slot(slot);
    let mut clock = svm.get_sysvar::<Clock>();
    clock.unix_timestamp = timestamp;
    clock.epoch = (slot.saturating_sub(FIRST_NORMAL_SLOT)) / SLOTS_PER_EPOCH + FIRST_NORMAL_EPOCH;
    clock.leader_schedule_epoch = clock.epoch + 1;

    let epoch_start_slot = FIRST_NORMAL_SLOT + (clock.epoch - FIRST_NORMAL_EPOCH) * SLOTS_PER_EPOCH;
    let slots_into_epoch = slot - epoch_start_slot;
    clock.epoch_start_timestamp = timestamp - (slots_into_epoch as f64 * 0.4) as i64;
    svm.set_sysvar::<Clock>(&clock);

    svm.set_sysvar::<LastRestartSlot>(&LastRestartSlot {
        last_restart_slot: 246_464_040,
    });
}
