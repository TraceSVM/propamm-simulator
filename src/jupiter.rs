use std::cell::Cell;

use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;

use crate::{
    constants::*,
    protocol::Protocol,
    svm::{get_associated_token_address, get_aux_token_address},
    ParsedPool,
};

thread_local! {

    static JUP_USE_NATIVE_DEST: Cell<bool> = const { Cell::new(false) };

    static HUMIDIFI_SWAP_ID: Cell<u64> = const { Cell::new(0) };
}

pub fn set_jup_use_native_dest(v: bool) -> bool {
    JUP_USE_NATIVE_DEST.with(|c| {
        let prev = c.get();
        c.set(v);
        prev
    })
}

#[inline]
fn jup_use_native_dest() -> bool {
    JUP_USE_NATIVE_DEST.with(|c| c.get())
}

pub fn set_humidifi_swap_id(v: u64) -> u64 {
    HUMIDIFI_SWAP_ID.with(|c| {
        let prev = c.get();
        c.set(v);
        prev
    })
}

#[inline]
fn humidifi_swap_id() -> u64 {
    HUMIDIFI_SWAP_ID.with(|c| c.get())
}

const ROUTE_DISCRIMINATOR: [u8; 8] = [0xe5, 0x17, 0xcb, 0x97, 0x7a, 0xe3, 0xad, 0x2a];

const ROUTE_V2_DISCRIMINATOR: [u8; 8] = [0xbb, 0x64, 0xfa, 0xcc, 0x31, 0xc4, 0xaf, 0x14];

const ROUTE_WITH_TOKEN_LEDGER_DISCRIMINATOR: [u8; 8] =
    [0x96, 0x56, 0x47, 0x74, 0xa7, 0x5d, 0x0e, 0x68];

const SET_TOKEN_LEDGER_DISCRIMINATOR: [u8; 8] = [0xe4, 0x55, 0xb9, 0x70, 0x4e, 0x4f, 0x4d, 0x02];

const CREATE_TOKEN_LEDGER_DISCRIMINATOR: [u8; 8] = [0xe8, 0xf2, 0xc5, 0xfd, 0xf0, 0x8f, 0x81, 0x34];

const SWAP_INDEX_HUMIDIFI_V2: u8 = 118;
const SWAP_INDEX_TESSERAV: u8 = 89;
const SWAP_INDEX_SOLFIV2: u8 = 95;
const SWAP_INDEX_ALPHAQ: u8 = 104;
const SWAP_INDEX_BISONFI_V2: u8 = 141;
const SWAP_INDEX_GOONFI_V2: u8 = 121;
const SWAP_INDEX_ZEROFI: u8 = 67;

const JUPITER_EVENT_AUTHORITY: Pubkey =
    solana_pubkey::pubkey!("D8cy77BBepLMngZx6ZukaTff5hCt1HrWyKk3Hnd9oitf");

const TESSERAV_JITO_DONT_FRONT: Pubkey =
    solana_pubkey::pubkey!("jitodontfront1111111111111111JustUseJupiter");

fn push_jito_sentinels(accounts: &mut Vec<AccountMeta>) {
    accounts.push(AccountMeta::new_readonly(TESSERAV_JITO_DONT_FRONT, false));
}

fn serialize_swap_variant(protocol: Protocol, is_base_to_quote: bool) -> Vec<u8> {
    match protocol {
        Protocol::Humidifi => {
            let mut data = vec![SWAP_INDEX_HUMIDIFI_V2];
            data.extend_from_slice(&humidifi_swap_id().to_le_bytes());
            data.push(u8::from(is_base_to_quote));
            data
        }
        Protocol::TesseraV => {
            vec![SWAP_INDEX_TESSERAV, u8::from(is_base_to_quote)]
        }
        Protocol::SolfiV2 => {
            vec![SWAP_INDEX_SOLFIV2, u8::from(!is_base_to_quote)]
        }
        Protocol::AlphaQ => {
            vec![SWAP_INDEX_ALPHAQ, u8::from(is_base_to_quote)]
        }
        Protocol::Bisonfi => {
            vec![SWAP_INDEX_BISONFI_V2, u8::from(is_base_to_quote)]
        }
        Protocol::GoonFi => {
            vec![SWAP_INDEX_GOONFI_V2, u8::from(!is_base_to_quote)]
        }
        Protocol::ZeroFi => {
            vec![SWAP_INDEX_ZEROFI]
        }
    }
}

fn build_remaining_accounts(
    protocol: Protocol,
    pool: &ParsedPool,
    owner: &Pubkey,
    _is_base_to_quote: bool,
    owner_base_ata: Pubkey,
    owner_quote_ata: Pubkey,
) -> Vec<AccountMeta> {
    match protocol {
        Protocol::Humidifi => {
            use crate::protocol::humidifi::{HUMIDIFI_PROTOCOL_ACCOUNT, JITO_VOTE_ACCOUNT};
            vec![
                AccountMeta::new_readonly(crate::protocol::HUMIDIFI_PROGRAM_ID, false),
                AccountMeta::new_readonly(*owner, false),
                AccountMeta::new(pool.id, false),
                AccountMeta::new(pool.base_vault, false),
                AccountMeta::new(pool.quote_vault, false),
                AccountMeta::new(owner_base_ata, false),
                AccountMeta::new(owner_quote_ata, false),
                AccountMeta::new_readonly(CLOCK_SYSVAR, false),
                AccountMeta::new_readonly(pool.base_token_program, false),
                AccountMeta::new_readonly(pool.quote_token_program, false),
                AccountMeta::new_readonly(INSTRUCTION_SYSVAR, false),
                AccountMeta::new_readonly(pool.base_mint, false),
                AccountMeta::new_readonly(pool.quote_mint, false),
                AccountMeta::new_readonly(HUMIDIFI_PROTOCOL_ACCOUNT, false),
                AccountMeta::new_readonly(JITO_VOTE_ACCOUNT, false),
                AccountMeta::new_readonly(JUPITER_V6, false),
            ]
        }
        Protocol::TesseraV => {
            let authority = pool.authority.unwrap_or_default();
            vec![
                AccountMeta::new_readonly(crate::protocol::tesserav::TESSERA_V_PROGRAM_ID, false),
                AccountMeta::new_readonly(authority, false),
                AccountMeta::new(pool.id, false),
                AccountMeta::new_readonly(*owner, false),
                AccountMeta::new(pool.base_vault, false),
                AccountMeta::new(pool.quote_vault, false),
                AccountMeta::new(owner_base_ata, false),
                AccountMeta::new(owner_quote_ata, false),
                AccountMeta::new_readonly(pool.base_mint, false),
                AccountMeta::new_readonly(pool.quote_mint, false),
                AccountMeta::new_readonly(pool.base_token_program, false),
                AccountMeta::new_readonly(pool.quote_token_program, false),
                AccountMeta::new_readonly(INSTRUCTION_SYSVAR, false),
            ]
        }
        Protocol::Bisonfi => {
            use crate::protocol::humidifi::JITO_VOTE_ACCOUNT;
            vec![
                AccountMeta::new_readonly(crate::protocol::BISONFI_PROGRAM_ID, false),
                AccountMeta::new(*owner, true),
                AccountMeta::new(pool.id, false),
                AccountMeta::new(pool.base_vault, false),
                AccountMeta::new(pool.quote_vault, false),
                AccountMeta::new(owner_base_ata, false),
                AccountMeta::new(owner_quote_ata, false),
                AccountMeta::new_readonly(pool.base_token_program, false),
                AccountMeta::new_readonly(pool.quote_token_program, false),
                AccountMeta::new_readonly(INSTRUCTION_SYSVAR, false),
                AccountMeta::new_readonly(JITO_VOTE_ACCOUNT, false),
                AccountMeta::new_readonly(JUPITER_V6, false),
            ]
        }
        Protocol::SolfiV2 => {
            let oracle = pool.oracle.unwrap_or_default();
            let orderbook = pool.orderbook.unwrap_or_default();
            vec![
                AccountMeta::new_readonly(crate::protocol::SOLFIV2_PROGRAM_ID, false),
                AccountMeta::new(*owner, false),
                AccountMeta::new(pool.id, false),
                AccountMeta::new_readonly(oracle, false),
                AccountMeta::new_readonly(orderbook, false),
                AccountMeta::new(pool.base_vault, false),
                AccountMeta::new(pool.quote_vault, false),
                AccountMeta::new(owner_base_ata, false),
                AccountMeta::new(owner_quote_ata, false),
                AccountMeta::new_readonly(pool.base_mint, false),
                AccountMeta::new_readonly(pool.quote_mint, false),
                AccountMeta::new_readonly(pool.base_token_program, false),
                AccountMeta::new_readonly(pool.quote_token_program, false),
                AccountMeta::new_readonly(INSTRUCTION_SYSVAR, false),
            ]
        }
        Protocol::AlphaQ => {
            let market_state = pool.market_state.unwrap_or_default();
            let mut accs = vec![
                AccountMeta::new_readonly(crate::protocol::alphaq::ALPHAQ_PROGRAM_ID, false),
                AccountMeta::new_readonly(*owner, false),
                AccountMeta::new_readonly(pool.id, false),
                AccountMeta::new(market_state, false),
                AccountMeta::new(owner_base_ata, false),
                AccountMeta::new(owner_quote_ata, false),
                AccountMeta::new(pool.base_vault, false),
                AccountMeta::new(pool.quote_vault, false),
                AccountMeta::new_readonly(pool.base_vault, false),
                AccountMeta::new_readonly(pool.quote_vault, false),
                AccountMeta::new_readonly(pool.quote_vault, false),
                AccountMeta::new_readonly(TOKEN_PROGRAM_ID, false),
                AccountMeta::new_readonly(INSTRUCTION_SYSVAR, false),
            ];
            if pool.base_token_program == TOKEN_2022_PROGRAM_ID {
                accs.push(AccountMeta::new_readonly(pool.base_mint, false));
                accs.push(AccountMeta::new_readonly(TOKEN_2022_PROGRAM_ID, false));
            }

            accs.push(AccountMeta::new_readonly(JUPITER_V6, false));
            accs
        }
        Protocol::GoonFi => {
            let event_authority = pool.event_authority.unwrap_or_default();
            let bloom_filter = pool.bloom_filter.unwrap_or_default();
            vec![
                AccountMeta::new_readonly(crate::protocol::goonfi::GOONFI_PROGRAM_ID, false),
                AccountMeta::new_readonly(*owner, false),
                AccountMeta::new(pool.id, false),
                AccountMeta::new(owner_base_ata, false),
                AccountMeta::new(owner_quote_ata, false),
                AccountMeta::new(pool.base_vault, false),
                AccountMeta::new(pool.quote_vault, false),
                AccountMeta::new_readonly(pool.base_mint, false),
                AccountMeta::new_readonly(pool.quote_mint, false),
                AccountMeta::new_readonly(event_authority, false),
                AccountMeta::new_readonly(bloom_filter, false),
                AccountMeta::new_readonly(INSTRUCTION_SYSVAR, false),
                AccountMeta::new_readonly(pool.base_token_program, false),
                AccountMeta::new_readonly(pool.quote_token_program, false),
            ]
        }
        Protocol::ZeroFi => {
            let extra_a = pool.extra_a.unwrap_or_default();
            let extra_b = pool.extra_b.unwrap_or_default();
            let (extra_in, vault_in, extra_out, vault_out, user_src, user_dst) =
                if _is_base_to_quote {
                    (
                        extra_a,
                        pool.base_vault,
                        extra_b,
                        pool.quote_vault,
                        owner_base_ata,
                        owner_quote_ata,
                    )
                } else {
                    (
                        extra_b,
                        pool.quote_vault,
                        extra_a,
                        pool.base_vault,
                        owner_quote_ata,
                        owner_base_ata,
                    )
                };
            vec![
                AccountMeta::new_readonly(crate::protocol::zerofi::ZEROFI_PROGRAM_ID, false),
                AccountMeta::new(pool.id, false),
                AccountMeta::new(extra_in, false),
                AccountMeta::new(vault_in, false),
                AccountMeta::new(extra_out, false),
                AccountMeta::new(vault_out, false),
                AccountMeta::new(user_src, false),
                AccountMeta::new(user_dst, false),
                AccountMeta::new(*owner, false),
                AccountMeta::new_readonly(TOKEN_PROGRAM_ID, false),
                AccountMeta::new_readonly(INSTRUCTION_SYSVAR, false),
            ]
        }
    }
}

pub fn build_jupiter_route_instruction(
    hops: &[(Protocol, &ParsedPool, bool)],
    owner: &Pubkey,
    input_amount: u64,
) -> Instruction {
    assert!(!hops.is_empty(), "route needs at least one hop");

    let hop_sides = |hop: &(Protocol, &ParsedPool, bool)| -> (Pubkey, Pubkey) {
        let (_, pool, b2q) = hop;
        if *b2q {
            (pool.base_mint, pool.quote_mint)
        } else {
            (pool.quote_mint, pool.base_mint)
        }
    };

    for i in 0..hops.len().saturating_sub(1) {
        let (_, out_i) = hop_sides(&hops[i]);
        let (in_next, _) = hop_sides(&hops[i + 1]);
        assert_eq!(
            out_i,
            in_next,
            "hop {i} output mint must match hop {} input mint",
            i + 1
        );
    }

    let (_source_mint, dest_mint) = hop_sides(&hops[hops.len() - 1]);

    debug_assert!(
        hops.len() <= 3,
        "build_jupiter_route_instruction: max 3 hops"
    );
    let mut hop_atas: [(Pubkey, Pubkey); 3] = [(Pubkey::default(), Pubkey::default()); 3];
    for (i, hop) in hops.iter().enumerate() {
        let (src, dst) = hop_sides(hop);
        hop_atas[i] = (
            get_associated_token_address(owner, &src),
            get_associated_token_address(owner, &dst),
        );
    }
    let owner_source_ata = hop_atas[0].0;

    let dest_slot_pubkey = if jup_use_native_dest() {
        hop_atas[hops.len() - 1].1
    } else {
        get_aux_token_address(owner, &dest_mint)
    };

    let mut accounts = vec![
        AccountMeta::new_readonly(TOKEN_PROGRAM_ID, false),
        AccountMeta::new(*owner, true),
        AccountMeta::new(owner_source_ata, false),
        AccountMeta::new(dest_slot_pubkey, false),
        AccountMeta::new_readonly(JUPITER_V6, false),
        AccountMeta::new_readonly(dest_mint, false),
        AccountMeta::new_readonly(JUPITER_V6, false),
        AccountMeta::new_readonly(JUPITER_EVENT_AUTHORITY, false),
        AccountMeta::new_readonly(JUPITER_V6, false),
    ];

    for (i, hop) in hops.iter().enumerate() {
        let (proto, pool, b2q) = (hop.0, hop.1, hop.2);
        let (hop_src_ata, hop_dst_ata) = hop_atas[i];
        let (owner_base_ata, owner_quote_ata) = if b2q {
            (hop_src_ata, hop_dst_ata)
        } else {
            (hop_dst_ata, hop_src_ata)
        };
        accounts.extend(build_remaining_accounts(
            proto,
            pool,
            owner,
            b2q,
            owner_base_ata,
            owner_quote_ata,
        ));
    }

    push_jito_sentinels(&mut accounts);

    let mut data = Vec::with_capacity(32 + hops.len() * 16);
    data.extend_from_slice(&ROUTE_DISCRIMINATOR);
    data.extend_from_slice(&(hops.len() as u32).to_le_bytes());
    for (i, (proto, _, b2q)) in hops.iter().enumerate() {
        write_swap_variant(&mut data, *proto, *b2q);
        data.push(100);
        data.push(i as u8);
        data.push((i + 1) as u8);
    }
    data.extend_from_slice(&input_amount.to_le_bytes());
    data.extend_from_slice(&0u64.to_le_bytes());
    data.extend_from_slice(&10000u16.to_le_bytes());
    data.push(0);

    Instruction {
        program_id: JUPITER_V6,
        accounts,
        data,
    }
}

pub fn build_jupiter_route_v2_instruction(
    hops: &[(Protocol, &ParsedPool, bool)],
    owner: &Pubkey,
    input_amount: u64,
) -> Instruction {
    assert!(!hops.is_empty(), "route_v2 needs at least one hop");

    let hop_sides = |hop: &(Protocol, &ParsedPool, bool)| -> (Pubkey, Pubkey) {
        let (_, pool, b2q) = hop;
        if *b2q {
            (pool.base_mint, pool.quote_mint)
        } else {
            (pool.quote_mint, pool.base_mint)
        }
    };

    for i in 0..hops.len().saturating_sub(1) {
        let (_, out_i) = hop_sides(&hops[i]);
        let (in_next, _) = hop_sides(&hops[i + 1]);
        assert_eq!(
            out_i,
            in_next,
            "hop {i} output mint must match hop {} input mint",
            i + 1
        );
    }

    let (source_mint, _) = hop_sides(&hops[0]);
    let (_, dest_mint) = hop_sides(&hops[hops.len() - 1]);
    let (source_tp, dest_tp) = {
        let (_, first_pool, first_b2q) = hops[0];
        let (_, last_pool, last_b2q) = hops[hops.len() - 1];
        let s_tp = if first_b2q {
            first_pool.base_token_program
        } else {
            first_pool.quote_token_program
        };
        let d_tp = if last_b2q {
            last_pool.quote_token_program
        } else {
            last_pool.base_token_program
        };
        (s_tp, d_tp)
    };

    debug_assert!(
        hops.len() <= 3,
        "build_jupiter_route_v2_instruction: max 3 hops"
    );
    let mut hop_atas: [(Pubkey, Pubkey); 3] = [(Pubkey::default(), Pubkey::default()); 3];
    for (i, hop) in hops.iter().enumerate() {
        let (src, dst) = hop_sides(hop);
        hop_atas[i] = (
            get_associated_token_address(owner, &src),
            get_associated_token_address(owner, &dst),
        );
    }
    let owner_source_ata = hop_atas[0].0;
    let owner_dest_ata = hop_atas[hops.len() - 1].1;

    let mut accounts = vec![
        AccountMeta::new_readonly(*owner, true),
        AccountMeta::new(owner_source_ata, false),
        AccountMeta::new(owner_dest_ata, false),
        AccountMeta::new_readonly(source_mint, false),
        AccountMeta::new_readonly(dest_mint, false),
        AccountMeta::new_readonly(source_tp, false),
        AccountMeta::new_readonly(dest_tp, false),
        AccountMeta::new_readonly(JUPITER_V6, false),
        AccountMeta::new_readonly(JUPITER_EVENT_AUTHORITY, false),
        AccountMeta::new_readonly(JUPITER_V6, false),
    ];

    for (i, hop) in hops.iter().enumerate() {
        let (proto, pool, b2q) = (hop.0, hop.1, hop.2);
        let (hop_src_ata, hop_dst_ata) = hop_atas[i];
        let (owner_base_ata, owner_quote_ata) = if b2q {
            (hop_src_ata, hop_dst_ata)
        } else {
            (hop_dst_ata, hop_src_ata)
        };
        accounts.extend(build_remaining_accounts(
            proto,
            pool,
            owner,
            b2q,
            owner_base_ata,
            owner_quote_ata,
        ));
    }

    push_jito_sentinels(&mut accounts);

    let mut data = Vec::with_capacity(64 + hops.len() * 16);
    data.extend_from_slice(&ROUTE_V2_DISCRIMINATOR);
    data.extend_from_slice(&input_amount.to_le_bytes());
    data.extend_from_slice(&0u64.to_le_bytes());
    data.extend_from_slice(&10000u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&(hops.len() as u32).to_le_bytes());
    for (i, (proto, _, b2q)) in hops.iter().enumerate() {
        write_swap_variant(&mut data, *proto, *b2q);
        data.extend_from_slice(&10000u16.to_le_bytes());
        data.push(i as u8);
        data.push((i + 1) as u8);
    }

    Instruction {
        program_id: JUPITER_V6,
        accounts,
        data,
    }
}

fn write_swap_variant(out: &mut Vec<u8>, protocol: Protocol, is_base_to_quote: bool) {
    match protocol {
        Protocol::Humidifi => {
            out.push(SWAP_INDEX_HUMIDIFI_V2);
            out.extend_from_slice(&humidifi_swap_id().to_le_bytes());
            out.push(u8::from(is_base_to_quote));
        }
        Protocol::TesseraV => {
            out.push(SWAP_INDEX_TESSERAV);
            out.push(u8::from(is_base_to_quote));
        }
        Protocol::SolfiV2 => {
            out.push(SWAP_INDEX_SOLFIV2);
            out.push(u8::from(!is_base_to_quote));
        }
        Protocol::AlphaQ => {
            out.push(SWAP_INDEX_ALPHAQ);
            out.push(u8::from(is_base_to_quote));
        }
        Protocol::Bisonfi => {
            out.push(SWAP_INDEX_BISONFI_V2);
            out.push(u8::from(is_base_to_quote));
        }
        Protocol::GoonFi => {
            out.push(SWAP_INDEX_GOONFI_V2);
            out.push(u8::from(!is_base_to_quote));
        }
        Protocol::ZeroFi => out.push(SWAP_INDEX_ZEROFI),
    }
}

pub fn build_jupiter_create_token_ledger_instruction(
    token_ledger: &Pubkey,
    payer: &Pubkey,
) -> Instruction {
    Instruction {
        program_id: JUPITER_V6,
        accounts: vec![
            AccountMeta::new(*token_ledger, true),
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
        data: CREATE_TOKEN_LEDGER_DISCRIMINATOR.to_vec(),
    }
}

pub fn build_jupiter_set_token_ledger_instruction(
    token_ledger: &Pubkey,
    token_account: &Pubkey,
) -> Instruction {
    Instruction {
        program_id: JUPITER_V6,
        accounts: vec![
            AccountMeta::new(*token_ledger, false),
            AccountMeta::new_readonly(*token_account, false),
        ],
        data: SET_TOKEN_LEDGER_DISCRIMINATOR.to_vec(),
    }
}

fn serialize_v1_route_plan_step(protocol: Protocol, is_base_to_quote: bool) -> Vec<u8> {
    let mut data = serialize_swap_variant(protocol, is_base_to_quote);
    data.push(100);
    data.push(0);
    data.push(1);
    data
}

fn build_route_with_token_ledger_data(protocol: Protocol, is_base_to_quote: bool) -> Vec<u8> {
    let mut data = Vec::with_capacity(64);
    data.extend_from_slice(&ROUTE_WITH_TOKEN_LEDGER_DISCRIMINATOR);
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend(serialize_v1_route_plan_step(protocol, is_base_to_quote));
    data.extend_from_slice(&0u64.to_le_bytes());
    data.extend_from_slice(&10000u16.to_le_bytes());
    data.push(0);
    data
}

pub fn build_jupiter_route_with_token_ledger_instruction(
    protocol: Protocol,
    pool: &ParsedPool,
    owner: &Pubkey,
    token_ledger: &Pubkey,
    is_base_to_quote: bool,
) -> Instruction {
    let (in_mint, out_mint, _in_tp, out_tp) = if is_base_to_quote {
        (
            pool.base_mint,
            pool.quote_mint,
            pool.base_token_program,
            pool.quote_token_program,
        )
    } else {
        (
            pool.quote_mint,
            pool.base_mint,
            pool.quote_token_program,
            pool.base_token_program,
        )
    };

    let owner_in_ata = get_associated_token_address(owner, &in_mint);
    let owner_out_ata = get_associated_token_address(owner, &out_mint);

    let (owner_base_ata, owner_quote_ata) = if is_base_to_quote {
        (owner_in_ata, owner_out_ata)
    } else {
        (owner_out_ata, owner_in_ata)
    };

    let mut accounts = vec![
        AccountMeta::new_readonly(out_tp, false),
        AccountMeta::new_readonly(*owner, true),
        AccountMeta::new(owner_in_ata, false),
        AccountMeta::new(owner_out_ata, false),
        AccountMeta::new_readonly(JUPITER_V6, false),
        AccountMeta::new_readonly(out_mint, false),
        AccountMeta::new_readonly(JUPITER_V6, false),
        AccountMeta::new_readonly(*token_ledger, false),
        AccountMeta::new_readonly(JUPITER_EVENT_AUTHORITY, false),
        AccountMeta::new_readonly(JUPITER_V6, false),
    ];

    accounts.extend(build_remaining_accounts(
        protocol,
        pool,
        owner,
        is_base_to_quote,
        owner_base_ata,
        owner_quote_ata,
    ));
    if matches!(protocol, Protocol::TesseraV) {
        accounts.push(AccountMeta::new_readonly(TESSERAV_JITO_DONT_FRONT, false));
    }

    Instruction {
        program_id: JUPITER_V6,
        accounts,
        data: build_route_with_token_ledger_data(protocol, is_base_to_quote),
    }
}
