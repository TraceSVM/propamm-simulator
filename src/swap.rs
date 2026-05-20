use std::path::PathBuf;

use anyhow::{anyhow, Result};
use litesvm::LiteSVM;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{v0::Message as V0Message, VersionedMessage};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;

use crate::{constants::*, protocol::Protocol, trace::transform_trace, types::*};

pub fn execute_swap(
    svm: &mut LiteSVM,
    owner: &Keypair,
    input_amount: u64,
    is_base_to_quote: bool,
    pool: &ParsedPool,
    trace: bool,
    trace_dir: &PathBuf,
    protocol: Protocol,
    extra_accounts: &[AccountMeta],
    fee_payer: Option<&Keypair>,
) -> Result<()> {
    println!("is base to quote: {}", is_base_to_quote);

    let mut swap_ix = crate::jupiter::build_jupiter_route_v2_instruction(
        &[(protocol, pool, is_base_to_quote)],
        &owner.pubkey(),
        input_amount,
    );
    swap_ix.accounts.extend_from_slice(extra_accounts);

    println!(
        "Jupiter route_v2: {} data bytes, {} accounts ({} extra), input_amount={}",
        swap_ix.data.len(),
        swap_ix.accounts.len(),
        extra_accounts.len(),
        input_amount
    );

    println!("Accounts ({}):", swap_ix.accounts.len());
    for (i, acc) in swap_ix.accounts.iter().enumerate() {
        println!(
            "  [{}] {} (writable={}, signer={})",
            i, acc.pubkey, acc.is_writable, acc.is_signer
        );
    }

    let compute_budget_ix = Instruction {
        program_id: COMPUTE_BUDGET_PROGRAM_ID,
        accounts: vec![],
        data: {
            let mut data = vec![2u8];
            data.extend_from_slice(&1_400_000u32.to_le_bytes());
            data
        },
    };

    let recent_blockhash = svm.latest_blockhash();
    let instructions = vec![compute_budget_ix, swap_ix];

    let tx = if let Some(payer) = fee_payer {
        let msg = V0Message::try_compile(&payer.pubkey(), &instructions, &[], recent_blockhash)?;
        VersionedTransaction::try_new(VersionedMessage::V0(msg), &[payer, owner])?
    } else {
        let msg = V0Message::try_compile(&owner.pubkey(), &instructions, &[], recent_blockhash)?;
        VersionedTransaction::try_new(VersionedMessage::V0(msg), &[owner])?
    };

    if std::env::var("DUMP_SYSVAR").is_ok() {
        if let Some(sysvar_acc) = svm.get_account(&crate::constants::INSTRUCTION_SYSVAR) {
            let data = &sysvar_acc.data;
            let first_bytes: Vec<String> = data[..data.len().min(32)]
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect();
            eprintln!(
                "SYSVAR_DUMP: size={} first_32={}",
                data.len(),
                first_bytes.join("")
            );
        }
    }

    let result = if trace {
        let (tx_result, trace_contexts) = svm.send_transaction_traced(tx, true, true);

        for (cpi_index, trace_ctx) in trace_contexts.iter().enumerate() {
            let Ok(raw_value) = serde_json::to_value(trace_ctx) else {
                eprintln!("Failed to serialize trace to JSON Value");
                continue;
            };
            let semantic_trace = transform_trace(&raw_value);

            let program_id = &semantic_trace.program_id;
            let program_id_short = if program_id.len() >= 8 {
                &program_id[..8]
            } else {
                program_id
            };
            let Ok(trace_json) = serde_json::to_string_pretty(&semantic_trace) else {
                eprintln!("Failed to serialize semantic trace to JSON");
                continue;
            };

            let direction_str = if is_base_to_quote { "b2q" } else { "q2b" };
            println!(
                "  CPI[{}]: program={} result={}",
                cpi_index, program_id, semantic_trace.execution_summary.result
            );
            let trace_file_path = trace_dir.join(format!(
                "trace_{}_cpi{}_{}_amt{}.json",
                program_id_short, cpi_index, direction_str, input_amount
            ));
            std::fs::create_dir_all(trace_dir).unwrap_or_else(|e| {
                eprintln!("Failed to create trace directory {:?}: {:?}", trace_dir, e)
            });
            std::fs::write(&trace_file_path, &trace_json).unwrap_or_else(|e| {
                eprintln!("Failed to write trace file {:?}: {:?}", trace_file_path, e);
            });
        }
        tx_result
    } else {
        svm.send_transaction(tx)
    };

    match result {
        Ok(meta) => {
            println!("Transaction succeeded. Logs:");
            for log in &meta.logs {
                println!("  {}", log);
                if log.contains("Error") || log.contains("failed") {
                    return Err(anyhow!("Swap failed: {}", log));
                }
            }
            Ok(())
        }
        Err(e) => {
            eprintln!("Transaction logs:");
            for log in &e.meta.logs {
                eprintln!("  {}", log);
            }
            Err(anyhow!("Transaction failed: {:?}", e.err))
        }
    }
}
