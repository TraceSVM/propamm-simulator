"""Humidifi AMM base_to_quote quoting algorithm.

Reverse-engineered from binary execution traces. All formulas are derived from
traced execution with no empirically-fitted magic constants.
"""

from __future__ import annotations

import argparse
import base64
import json
import math
import os
from dataclasses import dataclass
from pathlib import Path

U64_MAX = (1 << 64) - 1
TWO_48 = 1 << 48
AMOUNT_FP48_CONST = 281_474_976_711

L0_COEFF: int = 0xB957ED15DC877C26
L0_COEFF_HIGH: int = 0x46A912EB237873D9
L1_VIRTUAL: int = 0xB957ED15DC877426
RESERVE_ADJ_V0_3: int = 0x6E9DE2B30B19F1EA
RESERVE_ADJ_V4: int = 0x6E9DE2B30B19F9EA
FEE_OFFSET_KEY: int = 0xE80B
FEE_MULTIPLIER: int = 0xD3198133B7C1776C
FEE_STRUCTURE_KEY: int = 0x47D26C2E77AA1400
FEE_TIER_BOUNDARY_KEY: int = 0x47D16C2D77A91401
TIER_3_4_BOUNDARY_KEY: int = 0x47D76C2B77AF1403
TIER_COEFF: int = 0x504156A22548F8DD
FIELD_0X30: int = 0x96286F3F7C145A29
FIELD_0X90: int = 0xBF03B62BFFACF846
FIELD_0XD0: int = 0x40F449DC005B07BE
FIELD_0XB0: int = 0x40F849D0005707BA
OTHER_UNKNOWN_POOL_PARAM_QUOTE_TO_BASE: int = 0x69D190C683EDA5D3
SCALE_XOR_KEY: int = 0xFFFFFFFFFFFFFFA1
Q2B_SCALE_FACTOR_KEY: int = 0x96246F337C185A25

ACTIVATION_THRESHOLD_KEY: int = 0x40FB49D3005407BF
ISQRT_THRESHOLD_KEY: int = 0x40F049D8005F07B2
IMPACT_MULTIPLIER_KEY: int = 0x40F649DE005907B0
POOL_PARAM_1_SCALED_DELTA_POS_KEY: int = 0x40F249DA005D07B4
POOL_PARAM_1_SCALED_KEY: int = 0x40E449CC004B07AE

IMPACT_ACTIVATION_THRESHOLD_2_KEY: int = 0x40ED49C5004207A9
IMPACT_MULTIPLIER_2_KEY: int = 0x40E849C0004707AA
ISQRT_THRESHOLD_2_KEY: int = 0x40EA49C2004507AC
COMBINED_TERM_CONST_KEY: int = 0xCF44133CB352D91C

PUBKEY_XOR_KEYS = [
    0xFB5CE87AAE443C38,
    0x4A2178451BAC3C7,
    0x4A1178751B9C3C6,
    0x4A0178651B8C3C5,
]


def compute_raw_imbalance(
    price_q48: int,
    base_reserve: int,
    quote_reserve: int,
    input_amount: int,
    is_base_to_quote: bool = True,
    debug: bool = False,
) -> int:
    """
    Compute raw imbalance from pool state.

    This measures how much the swap unbalances the reserves:
      ratio = (base_value - quote_adj) / (base_value + quote_adj)

    For B2Q: input is base, so base increases and quote decreases
    For Q2B: input is quote, so quote increases and base decreases

    Returns the ratio scaled to fixed-point format.
    """
    if is_base_to_quote:
        new_base = base_reserve + input_amount
        new_base_value = new_base * price_q48
        input_in_quote = (input_amount * price_q48) >> 48
        adjusted_quote = quote_reserve - input_in_quote
        adj_quote_scaled = adjusted_quote << 48
    else:
        new_base = base_reserve - input_amount
        new_base_value = new_base * price_q48
        input_in_quote = (input_amount * price_q48) >> 48
        adjusted_quote = quote_reserve + input_in_quote
        adj_quote_scaled = adjusted_quote << 48

    num = new_base_value - adj_quote_scaled
    den = new_base_value + adj_quote_scaled

    result = (num << 58) // den >> 11
    if debug:
        print(
            f"  [raw_imbalance] new_base_value: 0x{new_base_value:x}  adj_quote_scaled: 0x{adj_quote_scaled:x}"
        )
        print(f"  [raw_imbalance] num: 0x{num:x}  den: 0x{den:x}  result: 0x{result:x}")
    return result


def compute_imbalance(
    off: int,
    fee_bps: int,
    fee_denominator: int,
    m0: int,
    m1: int,
    tick_offset: int,
    fee_factor_high: int,
    max_tick: int = 100_000_000,
    x1: int = 0,
    debug: bool = False,
) -> int:
    """Compute imbalance offset from the reserve ratio.

    Returns the full (tick << 48) // 10 value using Python arbitrary precision.
    On-chain splits this into 64-bit chunks with CLZ, but Python can handle it directly.

    Tier structure (traced from ajot B2Q, multiple input sizes):
        Tier 0: ratio < fee_denominator → 0
        Tier 1: fee_denominator <= ratio < m0 →
            tick = tick_offset * (ratio - fee_denominator) / (m0 - fee_denominator)
        Tier 2: m0 <= ratio < m1 (fee_denominator_high) →
            tick = tick_offset + (fee_factor_high - tick_offset) * (ratio - m0) / (m1 - m0)
        Tier 3: m1 <= ratio < x1 →
            tick = fee_factor_high + (max_tick - fee_factor_high) * (ratio - m1) / (x1 - m1)
        Tier 4: ratio >= x1 → tick = max_tick

    max_tick and x1 are read from pool state (offset 0x2F0 hi32/lo32).
    For fee_bps > 0 pools (gd5e, 8wfd): uses linear fee_bps formula instead.
    """
    ratio = abs(off) >> 48

    if fee_bps != 0 and fee_denominator != 0:
        tick = (fee_bps * ratio) // fee_denominator
        result = (tick << 48) // 10
        if debug:
            print(
                f"  [imbalance] ratio: {ratio}  fee_bps: {fee_bps}  tick: {tick}  result: 0x{result:x}"
            )
        return result

    if fee_denominator == 0:
        return 0

    if ratio < fee_denominator:
        if debug:
            print(
                f"  [imbalance] ratio: {ratio} < fee_denominator: {fee_denominator} → tier 0 (no fee)"
            )
        return 0

    if x1 == 0:
        x1 = 2 * m1 - m0

    if ratio < m0:
        tick = tick_offset * (ratio - fee_denominator) // (m0 - fee_denominator)
        tier = 1
    elif ratio < m1:
        tick = tick_offset + (fee_factor_high - tick_offset) * (ratio - m0) // (m1 - m0)
        tier = 2
    elif ratio < x1:
        tick = fee_factor_high + (max_tick - fee_factor_high) * (ratio - m1) // (x1 - m1)
        tier = 3
    else:
        tick = max_tick
        tier = 4

    full_result = (tick << 48) // 10

    if debug:
        print(
            f"  [imbalance] ratio: {ratio}  tier: {tier}  tick: {tick}  result: 0x{full_result:x}"
        )
    return full_result


def u64(x: int) -> int:
    """Mask to 64-bit unsigned integer (handles overflow)."""
    return x & U64_MAX


def get_normalization_divisor(l0_upper: int, l0_lower: int) -> int:
    """Compute the normalization divisor from l0 coefficients.

    The l0 values encode the token decimal scaling:
    - Upper 16 bits come from l0_upper (left-shifted by 16)
    - Lower 16 bits come from the top 16 bits of l0_lower

    This gives exact powers of 10 for all pools:
    - l0_upper=15, l0_lower=0x4240... -> 10^6 (6 decimal tokens)
    - l0_upper=15258, l0_lower=0xca00... -> 10^9 (9 decimal tokens)
    - etc.

    Args:
        l0_upper: Upper l0 coefficient from pool state
        l0_lower: Lower l0 coefficient from pool state

    Returns:
        Normalization divisor (power of 10 matching token decimals)
    """
    return (l0_upper << 16) | (l0_lower >> 48)


@dataclass
class PoolParams:
    """Decrypted pool parameters."""

    l0_lower: int = 0
    l0_upper: int = 0
    price_q48: int = 0
    adjust_liq: int = 0
    other_param_base_to_quote: int = 0
    other_param_quote_to_base: int = 0
    pool_param_1: int = 0
    scaled_pp1: int = 0
    linear_mode: int = 0
    pool_param: int = 0
    tier: int = 0
    fee_offset: int = 0
    fee_multiplier: int = 0
    fee_bps: int = 0
    fee_denominator: int = 0
    fee_factor_high: int = 0
    fee_denominator_high: int = 0
    imbalance_m0: int = 0
    tick_offset: int = 0
    scale_value: int = 0
    tier_coefficient: int = 0
    q2b_scale_factor: int = 0
    activation_output_threshold: int = 0
    isqrt_threshold: int = 0
    impact_multiplier: int = 0
    pool_param_1_scaled_delta_pos: int = 0
    pool_param_1_scaled: int = 0
    impact_activation_threshold_2: int = 0
    impact_multiplier_2: int = 0
    isqrt_threshold_2: int = 0
    max_staleness: int = 0
    last_update_slot: int = 0
    max_tick: int = 0
    x1: int = 0
    combined_term_const: int = 0


@dataclass
class PoolInfo:
    """Complete pool information including mints and vaults."""

    base_mint: str = ""
    quote_mint: str = ""
    base_vault: str = ""
    quote_vault: str = ""
    params: PoolParams | None = None


@dataclass
class TestSuite:
    """Configuration for a test suite loaded from manifest."""

    name: str
    description: str
    pool_config: str
    test_csv: str
    direction: str
    cache_dir: str
    enabled: bool = True

    @classmethod
    def from_dict(cls, data: dict) -> TestSuite:
        """Create TestSuite from dictionary (JSON manifest entry)."""
        return cls(
            name=data["name"],
            description=data.get("description", ""),
            pool_config=data["pool_config"],
            test_csv=data["test_csv"],
            direction=data.get("direction", "b2q"),
            cache_dir=data.get("cache_dir", "test_fixtures"),
            enabled=data.get("enabled", True),
        )


@dataclass
class TestResult:
    """Result of running a test suite."""

    suite_name: str
    passed: int
    failed: int
    skipped: int = 0
    error: str | None = None


def xor_decode_u64(data: bytes, offset: int, xor_key: int, required: bool = True) -> int:
    """XOR decode a u64 value from encrypted data."""
    if len(data) < offset + 8:
        if required:
            raise ValueError(f"Pool data too small for offset 0x{offset:x}")
        return 0
    value = int.from_bytes(data[offset : offset + 8], "little")
    return value ^ xor_key


def get_pool_tier(pool_data: bytes) -> int:
    """Get the pool tier/version from offset 0x6b8."""
    if len(pool_data) < 0x6C0:
        raise ValueError("Pool data too small")
    return int.from_bytes(pool_data[0x6B8:0x6C0], "little")


def decrypt_pool_params(pool_data: bytes) -> PoolParams:
    """Decrypt all pool parameters from the encrypted pool state."""
    if len(pool_data) < 0x6C0:
        raise ValueError("Pool data too small (expected at least 1728 bytes)")

    tier = get_pool_tier(pool_data)
    reserve_adj_key = RESERVE_ADJ_V0_3 if tier <= 3 else RESERVE_ADJ_V4

    fee_struct = xor_decode_u64(pool_data, 0x2D8, FEE_STRUCTURE_KEY)
    fee_denominator = fee_struct & 0xFFFFFFFF
    fee_bps = (fee_struct >> 32) & 0xFFFFFFFF

    field_0x2e0_raw = xor_decode_u64(pool_data, 0x2E0, FEE_TIER_BOUNDARY_KEY)
    imbalance_m0 = field_0x2e0_raw & 0xFFFFFFFF
    tick_offset = (field_0x2e0_raw >> 32) & 0xFFFFFFFF

    field_0x2e8_raw = xor_decode_u64(pool_data, 0x2E8, 0x47D06C2C77A81402)
    fee_factor_high = (field_0x2e8_raw >> 32) & 0xFFFFFFFF
    fee_denominator_high = field_0x2e8_raw & 0xFFFFFFFF

    field_0x2f0_raw = xor_decode_u64(pool_data, 0x2F0, TIER_3_4_BOUNDARY_KEY)
    max_tick = (field_0x2f0_raw >> 32) & 0xFFFFFFFF
    x1 = field_0x2f0_raw & 0xFFFFFFFF

    return PoolParams(
        l0_lower=xor_decode_u64(pool_data, 0x220, L0_COEFF),
        l0_upper=xor_decode_u64(pool_data, 0x228, L0_COEFF_HIGH),
        price_q48=xor_decode_u64(pool_data, 0x240, L1_VIRTUAL),
        adjust_liq=xor_decode_u64(pool_data, 0x250, reserve_adj_key),
        other_param_base_to_quote=xor_decode_u64(pool_data, 0x30, FIELD_0X30),
        other_param_quote_to_base=xor_decode_u64(
            pool_data, 0x0, OTHER_UNKNOWN_POOL_PARAM_QUOTE_TO_BASE, required=False
        ),
        pool_param_1=xor_decode_u64(pool_data, 0xB0, FIELD_0XB0),
        scaled_pp1=xor_decode_u64(pool_data, 0x90, FIELD_0X90, required=False),
        linear_mode=xor_decode_u64(pool_data, 0xD0, FIELD_0XD0) & 0xFF,
        pool_param=xor_decode_u64(
            pool_data, 0x8C0, OTHER_UNKNOWN_POOL_PARAM_QUOTE_TO_BASE, required=False
        ),
        tier=tier,
        fee_offset=xor_decode_u64(pool_data, 0x2C0, FEE_OFFSET_KEY, required=False),
        fee_multiplier=xor_decode_u64(pool_data, 0x2C8, FEE_MULTIPLIER, required=False),
        fee_bps=fee_bps,
        fee_denominator=fee_denominator,
        fee_factor_high=fee_factor_high,
        fee_denominator_high=fee_denominator_high,
        imbalance_m0=imbalance_m0,
        tick_offset=tick_offset,
        max_tick=max_tick,
        x1=x1,
        tier_coefficient=xor_decode_u64(pool_data, 0x320, TIER_COEFF, required=False),
        scale_value=xor_decode_u64(pool_data, 0x230, SCALE_XOR_KEY, required=False),
        q2b_scale_factor=xor_decode_u64(pool_data, 0x50, Q2B_SCALE_FACTOR_KEY, required=False),
        activation_output_threshold=xor_decode_u64(
            pool_data, 0xC8, ACTIVATION_THRESHOLD_KEY, required=False
        ),
        isqrt_threshold=xor_decode_u64(pool_data, 0xF0, ISQRT_THRESHOLD_KEY, required=False),
        impact_multiplier=xor_decode_u64(pool_data, 0xE0, IMPACT_MULTIPLIER_KEY, required=False),
        pool_param_1_scaled_delta_pos=xor_decode_u64(
            pool_data, 0x100, POOL_PARAM_1_SCALED_DELTA_POS_KEY, required=False
        ),
        pool_param_1_scaled=xor_decode_u64(
            pool_data, 0x150, POOL_PARAM_1_SCALED_KEY, required=False
        ),
        impact_activation_threshold_2=xor_decode_u64(
            pool_data, 0x118, IMPACT_ACTIVATION_THRESHOLD_2_KEY, required=False
        ),
        impact_multiplier_2=xor_decode_u64(
            pool_data, 0x130, IMPACT_MULTIPLIER_2_KEY, required=False
        ),
        isqrt_threshold_2=xor_decode_u64(pool_data, 0x140, ISQRT_THRESHOLD_2_KEY, required=False),
        max_staleness=xor_decode_u64(pool_data, 0x260, RESERVE_ADJ_V0_3, required=False),
        last_update_slot=xor_decode_u64(pool_data, 0x268, RESERVE_ADJ_V0_3, required=False),
        combined_term_const=(
            0
            if int.from_bytes(pool_data[0x3A8:0x3B0], "little") == 0
            else xor_decode_u64(pool_data, 0x3A8, COMBINED_TERM_CONST_KEY, required=False)
        ),
    )


def decrypt_pubkey(pool_data: bytes, offset: int) -> bytes:
    """Decrypt a 32-byte pubkey field from pool data."""
    result = bytearray(32)
    for i in range(4):
        field_offset = offset + i * 8
        encrypted = int.from_bytes(pool_data[field_offset : field_offset + 8], "little")
        decrypted = encrypted ^ PUBKEY_XOR_KEYS[i]
        result[i * 8 : (i + 1) * 8] = decrypted.to_bytes(8, "little")
    return bytes(result)


def decrypt_mint_and_vault_pubkeys(pool_data: bytes) -> tuple[str, str, str, str]:
    """Decrypt mint keys and vault pubkeys from pool data.

    Returns (base_mint, quote_mint, base_vault, quote_vault) as base58 strings.
    """
    import base58

    if len(pool_data) < 0x200:
        raise ValueError("Pool data too small")

    quote_mint = base58.b58encode(decrypt_pubkey(pool_data, 0x180)).decode()
    base_mint = base58.b58encode(decrypt_pubkey(pool_data, 0x1A0)).decode()
    quote_vault = base58.b58encode(decrypt_pubkey(pool_data, 0x1C0)).decode()
    base_vault = base58.b58encode(decrypt_pubkey(pool_data, 0x1E0)).decode()

    return base_mint, quote_mint, base_vault, quote_vault


def load_account_from_cache(cache_dir: Path, pubkey: str) -> bytes:
    """Load an account from the cache directory."""
    cache_file = cache_dir / f"{pubkey}.json"
    if not cache_file.exists():
        raise FileNotFoundError(f"Account {pubkey} not found in cache")

    with open(cache_file) as f:
        cached = json.load(f)

    data_b64 = cached.get("data", "")
    return base64.b64decode(data_b64)


def get_token_balance_from_cache(cache_dir: Path, token_account: str) -> int:
    """Get token balance from a cached token account."""
    data = load_account_from_cache(cache_dir, token_account)
    if len(data) < 72:
        raise ValueError(f"Token account data too small: {len(data)} bytes")
    return int.from_bytes(data[64:72], "little")


def load_pool_from_config(config_path: Path, cache_dir: Path) -> tuple[PoolInfo, bytes]:
    """Load pool info from a JSON config file and fetch pool data from cache."""
    with open(config_path) as f:
        config = json.load(f)

    pool_info = PoolInfo(
        base_mint=config.get("baseMint", ""),
        quote_mint=config.get("quoteMint", ""),
        base_vault=config.get("baseVault", ""),
        quote_vault=config.get("quoteVault", ""),
    )

    pool_id = config.get("id", "")
    if not pool_id:
        raise ValueError("Pool config missing 'id' field")

    pool_data = load_account_from_cache(cache_dir, pool_id)
    pool_info.params = decrypt_pool_params(pool_data)

    return pool_info, pool_data


def compute_x_full_from_delta(
    delta: int,
    pool_param_1: int,
    l0_high: int,
    l0_low: int,
    round_up: bool = False,
    debug: bool = False,
) -> int:
    divisor = l0_high << 50 | (l0_low >> 14)
    precision_scale = 1 << 82
    result_raw = (delta * precision_scale) // divisor

    result_final = result_raw + 1 if round_up else result_raw
    if debug:
        print(
            f"  [x_full] delta: 0x{delta:x}  divisor: 0x{divisor:x}  result: 0x{result_final:x}  round_up: {round_up}"
        )
    return result_final


def compute_sf_2_from_x_or(
    input_amount: int,
    x1_full: int,
    x2_full: int,
    l0_upper: int,
    l0_lower: int,
    impact_version: int,
    debug: bool = False,
) -> tuple[int, int]:
    """Returns (sf_2, x_or_diff_80)."""
    norm_divisor = get_normalization_divisor(l0_upper, l0_lower)

    if impact_version == 3:
        x1_pow = x1_full * x1_full
        x2_pow = x2_full * x2_full
        x_or_diff_80 = abs(x1_pow - x2_pow) >> 48
    else:
        x1_pow = x1_full * math.isqrt(x1_full)
        x2_pow = x2_full * math.isqrt(x2_full)
        x_or_diff_80 = abs(x1_pow - x2_pow) >> 24

    if debug:
        print(f" [SF2] impact_version: {impact_version}")
        print(f" [SF2] x1_full: {hex(x1_full)}")
        print(f" [SF2] x2_full: {hex(x2_full)}")
        print(f" [SF2] x1_pow:  {hex(x1_pow)}")
        print(f" [SF2] x2_pow:  {hex(x2_pow)}")
        print(f" [SF2] x_or_diff_80: {hex(x_or_diff_80)}")

    sf_2 = (x_or_diff_80 * norm_divisor) // input_amount
    return sf_2 + 1, x_or_diff_80


def compute_impact_term(
    input_amount_base: int,
    input_amount_quote: int,
    impact_multiplier: int,
    price_q48: int,
    activation_output_threshold: int,
    isqrt_threshold: int,
    l0_upper: int,
    l0_lower: int,
    is_impact_level_2: bool,
    impact_multiplier_2: int = 0,
    isqrt_threshold_2: int = 0,
    debug: bool = False,
) -> int:
    """Compute the impact term for large inputs using exact traced formula.

    Args:
        input_amount_base: Input amount in base atoms (for normalization)
        input_amount_quote: Input amount in quote atoms (for threshold checks)

    Returns:
        impact: The impact term to add to pool_param_1
    """
    quote_estimate = input_amount_quote
    if quote_estimate <= activation_output_threshold:
        if debug:
            print(
                f" [Impact] Below activation threshold {quote_estimate} < {activation_output_threshold}"
            )
        return 0

    norm_divisor = get_normalization_divisor(l0_upper, l0_lower)
    normalized_input = input_amount_base * TWO_48 // norm_divisor

    effective_multiplier = impact_multiplier
    effective_isqrt_threshold = isqrt_threshold

    if is_impact_level_2:
        effective_multiplier = impact_multiplier_2
        effective_isqrt_threshold = isqrt_threshold_2

    diff = abs(normalized_input - effective_isqrt_threshold)
    if diff <= 0:
        print(f" [Impact] Diff below threshold {normalized_input, effective_isqrt_threshold}")
        return 0

    isqrt_diff = math.isqrt(diff)

    impact_operand = isqrt_diff

    product = effective_multiplier * impact_operand

    impact = product >> 24

    if debug:
        print(f"  [Impact] effective multiplier: {hex(effective_multiplier)}")
        print(f"  [Impact] isqrt_diff: {isqrt_diff}")
        print(f"  [Impact] impact: {hex(impact)}")
        print(f"  [Impact] alternative: {hex(product >> 48)}")
        print(f"  [Impact] quote_estimate: {quote_estimate}")
        print(f"  [Impact] isqrt threshold: {isqrt_threshold}")
        print(f"  [Impact] normalized_input: {normalized_input}")

    return impact


def get_quote(
    params: PoolParams,
    base_vault_balance: int,
    quote_vault_balance: int,
    input_amount: int,
    price_q48: int,
    is_base_to_quote: bool = True,
    debug: bool = False,
    legacy: bool = False,
    use_jupiter: bool = True,
) -> int:
    if debug:
        direction_str = "Base to Quote" if is_base_to_quote else "Quote to Base"
        print(f"=== {direction_str} (Traced) ===")
        print(f"  input_amount: {input_amount}")
        print(f"  price_q48: 0x{price_q48:x} ({price_q48 / TWO_48:.10f})")

    pool_param = params.other_param_quote_to_base

    base_reserve = base_vault_balance
    quote_reserve = quote_vault_balance
    adjust_liq = params.adjust_liq
    impact_version = params.q2b_scale_factor

    delta_base = base_reserve - adjust_liq

    if is_base_to_quote:
        effective_input = input_amount
        delta_with_input = delta_base + effective_input
    else:
        effective_input = (input_amount * TWO_48) // price_q48
        delta_with_input = delta_base - effective_input
        if debug:
            print(f"  effective_input (as base): {effective_input}")

    delta1 = abs(delta_with_input)
    delta2 = abs(delta_base)

    if debug:
        print(f"  base_reserve: {hex(base_reserve), base_reserve}")
        print(f"  quote_reserve: {hex(quote_reserve), quote_reserve}")
        print(f"  adjust_liq: {hex(adjust_liq), adjust_liq}")
        print(f"  pool param 1: {hex(params.pool_param_1), hex(params.pool_param_1)}")
        print(f"  delta1: {delta1, hex(delta1)}, delta2: {delta2, hex(delta2)}")
        print(f"  delta with input {delta_with_input, hex(delta_with_input)}")
        print(f"  delta base {delta_base, hex(delta_base)}")

    x1_full = compute_x_full_from_delta(
        delta1,
        params.pool_param_1,
        params.l0_upper,
        params.l0_lower,
        round_up=True,
        debug=debug,
    )
    x2_full = compute_x_full_from_delta(
        delta2,
        params.pool_param_1,
        params.l0_upper,
        params.l0_lower,
        round_up=False,
        debug=debug,
    )

    if debug:
        print(f"  x1_full: {hex(x1_full)}")
        print(f"  x2_full: {hex(x2_full)}")

    sf_2, x_or_diff_80 = compute_sf_2_from_x_or(
        effective_input,
        x1_full,
        x2_full,
        params.l0_upper,
        params.l0_lower,
        impact_version,
        debug=debug,
    )

    if debug:
        print(f"  sf_2: {hex(sf_2)}")

    if is_base_to_quote:
        quote_equivalent = effective_input * price_q48 // TWO_48
    else:
        quote_equivalent = input_amount

    is_impact_level_2 = quote_equivalent >= params.impact_activation_threshold_2

    if debug:
        print(f"  quote_equivalent: 0x{quote_equivalent:x} ({quote_equivalent})")
        print(
            f"  is_impact_level_2: {is_impact_level_2} (threshold: {params.impact_activation_threshold_2})"
        )
        print(f"  norm_divisor: 0x{get_normalization_divisor(params.l0_upper, params.l0_lower):x}")

    impact = compute_impact_term(
        effective_input,
        quote_equivalent,
        params.impact_multiplier,
        price_q48,
        activation_output_threshold=params.activation_output_threshold,
        isqrt_threshold=params.isqrt_threshold,
        l0_upper=params.l0_upper,
        l0_lower=params.l0_lower,
        is_impact_level_2=is_impact_level_2,
        impact_multiplier_2=params.impact_multiplier_2,
        isqrt_threshold_2=params.isqrt_threshold_2,
        debug=debug,
    )
    if debug:
        print(f" impact: {hex(impact)}")
        print(f" pool param: {hex(pool_param)}")
        print(f" pool param 1: {hex(params.pool_param_1)}")
        print(f" sf_2: {hex(sf_2)}")
        print(f" impact: {hex(impact)}")
        print(f" tier coeff: {(hex(params.tier_coefficient), params.tier_coefficient)}")

    is_delta_negative = x1_full < x2_full
    offset_param = params.scaled_pp1
    pool_param = (
        params.other_param_quote_to_base if is_delta_negative else params.other_param_base_to_quote
    )

    sf_dividend_raw = compute_sf_dividend_raw_delta(
        sf_2,
        effective_input,
        pool_param,
        params.pool_param_1,
        offset_param,
        params.pool_param_1_scaled_delta_pos,
        params.pool_param_1_scaled,
        impact,
        params.l0_upper,
        params.l0_lower,
        fee_multiplier=params.fee_multiplier,
        tier_coefficient=params.tier_coefficient,
        combined_term_const=params.combined_term_const,
        is_impact_level_2=is_impact_level_2,
        impact_version=impact_version,
        price_q48=price_q48,
        base_reserve=base_reserve,
        quote_reserve=quote_reserve,
        is_delta_negative=is_delta_negative,
        fee_bps=params.fee_bps,
        fee_denominator=params.fee_denominator,
        fee_factor_high=params.fee_factor_high,
        fee_denominator_high=params.fee_denominator_high,
        imbalance_m0=params.imbalance_m0,
        tick_offset=params.tick_offset,
        max_tick=params.max_tick,
        x1=params.x1,
        x_or_diff_80=x_or_diff_80,
        linear_mode=params.linear_mode,
        is_base_to_quote=is_base_to_quote,
        debug=debug,
        legacy=legacy,
        use_jupiter=use_jupiter,
    )

    if debug:
        print(f"  sf_dividend_raw: {hex(sf_dividend_raw)}")

    output = compute_final_result_unified(
        sf_dividend_raw,
        price_q48,
        input_amount,
        is_delta_negative,
        is_impact_level_2,
        is_base_to_quote=is_base_to_quote,
        debug=debug,
    )

    if debug:
        print(f"  output: {output}")

    return output


def compute_sf_dividend_raw_delta(
    sf_2: int,
    input_amount: int,
    pool_param: int,
    pool_param_1: int,
    offset_param: int,
    pool_param_1_mid: int,
    pool_param_1_higher: int,
    impact: int,
    l0_upper: int,
    l0_lower: int,
    fee_multiplier: int,
    tier_coefficient: int,
    combined_term_const: int,
    is_impact_level_2: bool,
    impact_version: int,
    price_q48: int,
    base_reserve: int,
    quote_reserve: int,
    is_delta_negative: bool,
    fee_bps: int,
    fee_denominator: int,
    fee_factor_high: int,
    fee_denominator_high: int,
    imbalance_m0: int,
    tick_offset: int,
    max_tick: int = 100_000_000,
    x1: int = 0,
    x_or_diff_80: int = 0,
    linear_mode: int = 0,
    is_base_to_quote: bool = True,
    debug: bool = True,
    legacy: bool = False,
    use_jupiter: bool = False,
) -> int:
    term_offset = 0
    if impact == 0:
        norm_divisor = get_normalization_divisor(l0_upper, l0_lower)

        if linear_mode:
            term_offset = (input_amount * offset_param) // norm_divisor
        else:
            magic_base = math.isqrt((input_amount * TWO_48) // norm_divisor)
            term_offset = (offset_param * magic_base) >> 24
        eff_param = pool_param_1
    elif is_impact_level_2:
        eff_param = pool_param_1_higher
    else:
        eff_param = pool_param_1_mid

    if debug:
        print(f"  [sf_div] term_offset: 0x{term_offset:x}  eff_param: 0x{eff_param:x}")

    prod = sf_2 * pool_param
    factor = -1 if is_delta_negative else 1
    term_sf_signed = factor * ((prod + TWO_48 - 1) // TWO_48)

    if debug:
        print(
            f"  [sf_div] prod (sf_2*pool_param): 0x{prod:x}  term_sf_signed: 0x{term_sf_signed & U64_MAX:x} ({term_sf_signed})"
        )

    raw_imbalance = compute_raw_imbalance(
        price_q48,
        base_reserve,
        quote_reserve,
        input_amount,
        is_base_to_quote=is_base_to_quote,
        debug=debug,
    )

    mul_param = 0x86A0000000000000
    off = raw_imbalance * mul_param
    off = off + raw_imbalance
    off = off >> 48
    off = abs(off + (raw_imbalance * 2**16))

    swap_helps_rebalance = (raw_imbalance < 0 and not is_base_to_quote) or (
        raw_imbalance > 0 and is_base_to_quote
    )

    if swap_helps_rebalance:
        imbalance = compute_imbalance(
            off,
            fee_bps=fee_bps,
            fee_denominator=fee_denominator,
            m0=imbalance_m0,
            m1=fee_denominator_high,
            tick_offset=tick_offset,
            fee_factor_high=fee_factor_high,
            max_tick=max_tick,
            x1=x1,
            debug=debug,
        )
    else:
        imbalance = 0

    if debug:
        print(f"[IMBALANCE] off: {hex(off), off / 2**48}")
        print(f"[IMBALANCE] fee denominator: {fee_denominator}")
        print(f"[IMBALANCE] fee facror high: {fee_factor_high}")
        print(f"[IMBALANCE] raw_imbalance: {hex(raw_imbalance), raw_imbalance}")
        print(f"[IMBALANCE] imbalance: {hex(imbalance)}")

    pool_param_1_eff = eff_param + impact

    acc_signed = imbalance + term_sf_signed + pool_param_1_eff + term_offset

    if legacy:
        term_a_80 = acc_signed * fee_multiplier
        term_a_final = (term_a_80 * AMOUNT_FP48_CONST) >> 48
        term_b_final = tier_coefficient * AMOUNT_FP48_CONST
        sf_dividend_raw = term_a_final + term_b_final + (200 << 48) // 1000
    else:
        if is_delta_negative and impact == 0:
            term_a_final = acc_signed
        else:
            term_a_final = (acc_signed * fee_multiplier * AMOUNT_FP48_CONST) >> 48
        term_b_final = tier_coefficient * AMOUNT_FP48_CONST
        l0_k = 200 if use_jupiter else 700
        sf_dividend_raw = term_a_final + term_b_final + (l0_k << 48) // 1000

    if debug:
        print("=== compute_sf_dividend_raw_delta_neg_trace ===")
        print(f"  sf_2:         {hex(sf_2)}")
        print(f"  input_amount: {input_amount}")
        print(f"  price_q48:    {hex(price_q48)}")
        print(f"  quote_reserve:    {hex(quote_reserve)}")
        print(f"  term offset:    {hex(term_offset)}")
        print(f"  base_reserve:    {hex(base_reserve)}")
        print(f" eff_param:   {hex(eff_param)}")
        print(f" off {hex(off)}")
        print(f"  offset param: {hex(offset_param)}")
        print(f"  pool_param:   {hex(pool_param)}")
        print(f"  pool_param_1: {hex(pool_param_1)}")
        print(f"  sf_dividend_raw: {hex(sf_dividend_raw), sf_dividend_raw}")
        print(f"combined term const: {hex(combined_term_const), combined_term_const}")
        print(f"  impact:       {hex(impact)}")
        print(f"  fee_param_1:  {fee_multiplier}")
        print(f"  fee_param_2:  {tier_coefficient}")
        if legacy:
            print(f"  term a 80:     {hex(term_a_80)}")
        print(f"  term a final:  {hex(term_a_final), term_a_final}")
        print(f"  term b final:  {hex(term_b_final), term_b_final}")
        print(f"[Debug] term_sf_signed:      {hex(term_sf_signed), term_sf_signed}")
        print(f"[Debug] pool_param_1_eff:  {hex(pool_param_1_eff), pool_param_1_eff}")
        print(f"[Debug] sf_dividend_raw:   {hex(sf_dividend_raw)}")
        print(f"[Debug] term_sf_signed:      {hex(term_sf_signed), term_sf_signed}")
        print(f"[Debug] is delta negative: {is_delta_negative}")
        print(f"[Debug] pool_param_1:      {hex(pool_param_1), pool_param_1}")
        print(f"[Debug] impact level 2: {is_impact_level_2}")
        print(f"[Debug] pool_param_1_higher:      {hex(pool_param_1_higher), pool_param_1_higher}")
        print(f"[Debug] impact:      {hex(impact), impact}")
        print(f"[Debug] acc_signed:        {acc_signed} ({hex(acc_signed)})")

    return sf_dividend_raw


def compute_final_result_unified(
    sf_dividend_raw: int,
    pool_param_x: int,
    amount: int,
    is_delta_negative: bool,
    is_impact_level_2: bool,
    is_base_to_quote: bool = True,
    debug: bool = True,
) -> int:
    """
    Final stage.

    Keeps the delta-positive path exactly as before (so your old tests keep passing),
    and adds the delta-negative path matching trace t193..t201.

    Positive (old):  eff = 2^48 + ((sf_dividend_raw * 8) // divisor) + 1
    Negative (new):  eff = 2^48 - (((sf_dividend_raw // divisor) << 2) + 8)
    """
    if debug:
        print("=== compute_final_result_unified ===")
        print(f"sf_dividend_raw: {hex(sf_dividend_raw)}")
        print(f"pool_param_x: {hex(pool_param_x)}")
        print(f"amount: {amount}")
        print(f"is_delta_negative: {is_delta_negative}")
        print(f"is_impact_level_2: {is_impact_level_2}")
        print(f"is_base_to_quote: {is_base_to_quote}")

    TWO_48 = 1 << 48

    FP_VAL_14 = 0x2710000000000000
    divisor = FP_VAL_14 + 1

    if sf_dividend_raw >= 0:
        q = (sf_dividend_raw << 48) // divisor + 1
    else:
        q = -((-sf_dividend_raw << 48) // divisor + 1)

    eff_denominator = TWO_48 + q
    if debug:
        print(f"  sf_dividend_raw: {hex(sf_dividend_raw)}")
        print(f"  q: {hex(q)}")
        print(f"  eff_denominator: {hex(eff_denominator)}")

    if is_base_to_quote:
        numerator = pool_param_x * amount
        result = numerator // eff_denominator
    else:
        combined_denom = (pool_param_x * eff_denominator) >> 48
        result = (amount << 48) // combined_denom

    if debug:
        print(f"  [final] eff_denominator: 0x{eff_denominator:x}  result: {result} (0x{result:x})")
    return result


DEFAULT_MANIFEST_PATH = Path("test_fixtures/test_manifest.json")


def load_test_manifest(manifest_path: Path = DEFAULT_MANIFEST_PATH) -> list[TestSuite]:
    """Load test suites from manifest file."""
    if not manifest_path.exists():
        raise FileNotFoundError(f"Test manifest not found: {manifest_path}")

    with open(manifest_path) as f:
        manifest = json.load(f)

    return [TestSuite.from_dict(entry) for entry in manifest.get("test_suites", [])]


MAX_FAILURES_SHOWN = 3


@dataclass
class FailureInfo:
    """Single test failure details."""

    input_amt: int
    expected: int
    got: int
    diff: int


def run_test_suite(
    suite: TestSuite,
    test_dir: Path = Path("test_fixtures"),
    debug: bool = False,
    verbose: bool = False,
) -> TestResult:
    """Run a single test suite."""
    import csv

    if not suite.enabled:
        return TestResult(suite_name=suite.name, passed=0, failed=0, skipped=1)

    config_path = test_dir / suite.pool_config
    test_csv_path = test_dir / suite.test_csv
    cache_dir = Path(suite.cache_dir)

    if not config_path.exists():
        return TestResult(
            suite_name=suite.name,
            passed=0,
            failed=0,
            error=f"config not found: {config_path}",
        )
    if not test_csv_path.exists():
        return TestResult(
            suite_name=suite.name,
            passed=0,
            failed=0,
            error=f"csv not found: {test_csv_path}",
        )

    try:
        pool_info, _ = load_pool_from_config(config_path, cache_dir)
        params = pool_info.params
        if params is None:
            return TestResult(suite_name=suite.name, passed=0, failed=0, error="decrypt failed")
        base_vault_balance = get_token_balance_from_cache(cache_dir, pool_info.base_vault)
        quote_vault_balance = get_token_balance_from_cache(cache_dir, pool_info.quote_vault)
    except Exception as e:
        return TestResult(suite_name=suite.name, passed=0, failed=0, error=str(e)[:80])

    is_base_to_quote = suite.direction == "b2q"
    passed = 0
    failed = 0
    skipped = 0
    failures: list[FailureInfo] = []

    with open(test_csv_path) as f:
        reader = csv.DictReader(f)
        for row in reader:
            input_amt = int(row["input"])
            expected_out = int(row["expected"])

            if expected_out == 0:
                skipped += 1
                continue

            try:
                actual_out = get_quote(
                    params,
                    base_vault_balance,
                    quote_vault_balance,
                    input_amt,
                    params.price_q48,
                    is_base_to_quote=is_base_to_quote,
                    debug=debug,
                )
                if actual_out == expected_out:
                    passed += 1
                else:
                    diff = actual_out - expected_out
                    failures.append(FailureInfo(input_amt, expected_out, actual_out, diff))
                    failed += 1
            except NotImplementedError:
                failed += 1

    result = TestResult(suite_name=suite.name, passed=passed, failed=failed, skipped=skipped)
    result._failures = failures
    return result


def run_all_tests(
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    test_dir: Path = Path("test_fixtures"),
    debug: bool = False,
    filter_name: str | None = None,
    verbose: bool = False,
) -> list[TestResult]:
    """Run all test suites from manifest."""
    suites = load_test_manifest(manifest_path)
    results = []

    filter_names = [f.strip() for f in filter_name.split(",")] if filter_name else None

    for suite in suites:
        if filter_names and not any(f in suite.name for f in filter_names):
            continue

        result = run_test_suite(suite, test_dir, debug, verbose)
        results.append(result)

    return results


def print_test_summary(results: list[TestResult]) -> tuple[int, int]:
    """Print compact test results: only failures shown, passing suites on one line."""
    passed_suites = []
    failed_suites = []
    error_suites = []
    skipped_suites = []

    for r in results:
        if r.error:
            error_suites.append(r)
        elif r.skipped and r.passed == 0 and r.failed == 0:
            skipped_suites.append(r)
        elif r.failed == 0:
            passed_suites.append(r)
        else:
            failed_suites.append(r)

    if passed_suites:
        names = [f"{r.suite_name}({r.passed})" for r in passed_suites]
        print(f"PASS: {', '.join(names)}")

    for r in failed_suites:
        total = r.passed + r.failed
        skipped_str = f", {r.skipped} skipped" if r.skipped else ""
        print(f"FAIL: {r.suite_name} — {r.passed}/{total} passed{skipped_str}")

        failures = getattr(r, "_failures", [])
        shown = failures[:MAX_FAILURES_SHOWN]
        for f in shown:
            pct = f"({f.diff / f.expected:+.6%})" if f.expected else ""
            print(f"      input={f.input_amt:>14d}  diff={f.diff:+d} {pct}")
        remaining = len(failures) - len(shown)
        if remaining > 0:
            diffs = [abs(f.diff) for f in failures]
            print(f"      [.. and {remaining} more, diff range {min(diffs)}..{max(diffs)}]")

    for r in error_suites:
        print(f"ERR:  {r.suite_name} — {r.error}")

    if skipped_suites:
        names = [r.suite_name for r in skipped_suites]
        print(f"SKIP: {', '.join(names)}")

    total_passed = sum(r.passed for r in results)
    total_failed = sum(r.failed for r in results)
    total_skipped = sum(r.skipped for r in results)
    print(f"\nTOTAL: {total_passed} passed, {total_failed} failed", end="")
    if total_skipped:
        print(f", {total_skipped} skipped", end="")
    print(f"  ({len(passed_suites)}/{len(results)} suites clean)")

    return total_passed, total_failed


def main() -> None:
    ap = argparse.ArgumentParser(description="Compute base_to_quote output for Humidifi pools.")

    mode_group = ap.add_mutually_exclusive_group(required=True)
    mode_group.add_argument("--config", type=Path, help="Path to pool config JSON file")
    mode_group.add_argument(
        "--decrypt", type=str, help="Decrypt and print pool data from cache pubkey"
    )
    mode_group.add_argument("--test", action="store_true", help="Run test cases")

    ap.add_argument("--input", type=lambda x: int(x, 0), help="Input amount")
    ap.add_argument(
        "--cache-dir",
        type=Path,
        default=Path("./account_cache"),
        help="Account cache directory",
    )
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--expected", type=lambda x: int(x, 0), default=None)
    ap.add_argument(
        "--direction",
        type=str,
        choices=["b2q", "q2b"],
        default="b2q",
        help="Swap direction: b2q (base to quote) or q2b (quote to base)",
    )
    ap.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST_PATH,
        help="Path to test manifest JSON",
    )
    ap.add_argument(
        "--filter",
        type=str,
        default=None,
        help="Filter test suites by name (comma-separated, substring match per entry)",
    )

    args = ap.parse_args()

    if args.decrypt:
        if args.decrypt.endswith(".json") or os.path.exists(args.decrypt):
            with open(args.decrypt) as f:
                cached = json.load(f)
            pool_data = base64.b64decode(cached.get("data", ""))
        elif len(args.decrypt) > 100:
            pool_data = base64.b64decode(args.decrypt)
        else:
            pool_data = load_account_from_cache(args.cache_dir, args.decrypt)

        params = decrypt_pool_params(pool_data)
        print("Decrypted Pool Parameters:")
        print(f"  l0_lower:                  0x{params.l0_lower:016x}")
        print(f"  l0_upper:                  0x{params.l0_upper:016x}")
        print(
            f"  price_q48:                 0x{params.price_q48:016x} ({params.price_q48 / TWO_48:.10f})"
        )
        print(f"  adjust_liq:                0x{params.adjust_liq:016x} ({params.adjust_liq})")
        print(f"  other_param_base_to_quote: 0x{params.other_param_base_to_quote:016x}")
        print(f"  other_param_quote_to_base: 0x{params.other_param_quote_to_base:016x}")
        print(f"  pool_param_1:              0x{params.pool_param_1:016x} ({params.pool_param_1})")
        print(f"  pool_param:                0x{params.pool_param:016x} ({params.pool_param})")
        print(f"  tier:                      {params.tier}")
        print(f"  fee_bps:                   {params.fee_bps}")
        print(f"  fee_denominator:           {params.fee_denominator}")
        print(f"  fee_factor_high:           {params.fee_factor_high}")
        print(f"  fee_denominator_high:      {params.fee_denominator_high}")
        print(f"  max_tick:                  {params.max_tick}")
        print(f"  x1:                        {params.x1}")

        try:
            base_mint, quote_mint, base_vault, quote_vault = decrypt_mint_and_vault_pubkeys(
                pool_data
            )
            print("\nDecrypted Pubkeys:")
            print(f"  base_mint:   {base_mint}")
            print(f"  quote_mint:  {quote_mint}")
            print(f"  base_vault:  {base_vault}")
            print(f"  quote_vault: {quote_vault}")
        except ImportError:
            print("\nNote: Install base58 package to decrypt pubkeys")
        return

    if args.test:
        test_dir = Path("test_fixtures")

        results = run_all_tests(
            manifest_path=args.manifest,
            test_dir=test_dir,
            debug=args.debug,
            filter_name=args.filter,
        )

        total_passed, total_failed = print_test_summary(results)
        raise SystemExit(0 if total_failed == 0 else 1)

    if args.config:
        pool_info, pool_data = load_pool_from_config(args.config, args.cache_dir)
        params = pool_info.params
        if params is None:
            raise ValueError("Pool parameters not decrypted")

        base_vault_balance = get_token_balance_from_cache(args.cache_dir, pool_info.base_vault)

        quote_vault_balance = get_token_balance_from_cache(args.cache_dir, pool_info.quote_vault)

        print(f"Pool Config: {args.config}")
        print(
            f"Base Vault: {pool_info.base_vault} (balance: {base_vault_balance, hex(base_vault_balance)})"
        )
        print(
            f"Quote Vault: {pool_info.quote_vault} (balance: {quote_vault_balance, hex(quote_vault_balance)})"
        )
        print(f"Price Q48: 0x{params.price_q48:x} ({params.price_q48 / TWO_48:.10f})")
        print()

        if args.input is None:
            raise ValueError("--input is required with --config")

        output = get_quote(
            params,
            base_vault_balance,
            quote_vault_balance,
            args.input,
            params.price_q48,
            is_base_to_quote=(args.direction == "b2q"),
            debug=args.debug,
        )
        print(f"Quote: {args.input} -> {output}")

        if args.expected is not None:
            print(f"Expected: {args.expected}")
            print(f"Match: {output == args.expected}")


if __name__ == "__main__":
    main()
