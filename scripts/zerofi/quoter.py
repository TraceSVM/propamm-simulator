#!/usr/bin/env python3
"""ZeroFi quoter — reverse-engineered pricing logic with exact BPF soft float.

Program ID: ZERor4xhbUycZ6gb9ntrhqscUcZmAbQDjEAtCf4hbZY

Pool account layout (pair, ~7456 bytes):
  0x00:   u64   version/status (4 = active)
  0x088:  [u8;32]  pubkey (base mint?)
  0x0C8:  [u8;32]  pubkey (quote mint?)
  0x110:  tier[0].input  (u64, first depth tier breakpoint)
  0x120:  tier[0].param  (u32, fee scaling param for this tier)
  0x148:  tier[1].input  ... (stride 0x38 = 56 bytes per tier)
  0x358:  u64   fee_num_a (base fee parameter)
  0x360:  u64   param_denom (used as pair[0xB90]*pair[0x120]//2000)
  0x744:  u8    active flag
  0xB48:  f64   oracle_mid_a (1.0 for base token)
  0xB50:  f64   oracle_bid   (base→quote price)
  0xB68:  f64   oracle_ask   (quote→base price)
  0xB70:  f64   oracle_mid_b (1.0 for quote reference)
  0xB90:  u64   fee_denom
  0xBC0:  u64   timestamp
  0xBC8:  u64   slot
  0x1910: u64   last_restart_slot comparison value

Extra account layout (extraA/extraB, ~1072 bytes):
  0x358:  u16   fee_observation_value (dynamic, updated by cranker)

Pricing formula (small amounts, linear regime):
  half = (pair[0xB90] * pair[0x120]) // 2000

  Q2B (quote→base):
    fee_val = extraA[0x358] + half
    correction = 1.0 - fee_val * 1e-7  (as f64 raw bits)
    output = bpf_f64_to_int(bpf_int_mul(bpf_correction_mul(correction_raw, oracle_ask_raw), amount_in))

  B2Q (base→quote):
    fee_val = extraA[0x358] - half
    correction = 1.0 + fee_val * 1e-7  (as f64 raw bits)
    output = bpf_f64_to_int(bpf_int_mul(bpf_correction_mul(correction_raw, oracle_bid_raw), amount_in))

  For large amounts, depth tiers at pair[0x110+i*0x38] apply price impact.
"""

import argparse
import base64
import json
import struct
from dataclasses import dataclass, field
from pathlib import Path


def _bpf_soft_mul(a_mant_53, b_mant_64, sign, result_exp):
    """Core BPF soft float multiply with proper conditional rounding.

    The BPF computes a full 4-product multiplication (hi*hi, hi*lo, lo*hi, lo*lo)
    and uses the 3 lowest mantissa bits for rounding: >4 → round up, ≤4 → no round.
    (Verified via BPF disassembly at pc:27159: and64 r1,7; jle r1,4,skip; add64 r2,1)
    """
    full = a_mant_53 * b_mant_64

    top_bit = full.bit_length() - 1
    if top_bit >= 116:
        result_mant = (full >> 64) & 0xFFFFFFFFFFFFF
        round_bits = (full >> 61) & 7
        result_exp += 1
    else:
        result_mant = (full >> 63) & 0xFFFFFFFFFFFFF
        round_bits = (full >> 60) & 7

    raw = (sign << 63) | (result_exp << 52) | result_mant
    if round_bits > 4:
        raw += 1
    return raw


def bpf_correction_mul(corr_raw: int, oracle_raw: int) -> int:
    """BPF software float: correction x oracle with conditional rounding."""
    c_exp = (corr_raw >> 52) & 0x7FF
    c_mant = (corr_raw & 0xFFFFFFFFFFFFF) | (1 << 52)
    o_exp = (oracle_raw >> 52) & 0x7FF
    o_sign = (oracle_raw >> 63) & 1
    o64 = ((oracle_raw & 0xFFFFFFFFFFFFF) << 11) | (1 << 63)

    return _bpf_soft_mul(c_mant, o64, o_sign, c_exp + o_exp - 1023)


def bpf_int_mul(factor_raw: int, int_val: int) -> int:
    """BPF software float: factor (f64) x integer with conditional rounding."""
    f_exp = (factor_raw >> 52) & 0x7FF
    f_mant = (factor_raw & 0xFFFFFFFFFFFFF) | (1 << 52)
    if int_val == 0:
        return 0
    bits = int_val.bit_length()
    int64 = int_val << (64 - bits)
    int_exp = 1023 + bits - 1

    return _bpf_soft_mul(f_mant, int64, 0, f_exp + int_exp - 1023)


def bpf_f64_to_int(raw: int) -> int:
    """Convert BPF f64 raw bits to truncated integer (floor toward zero)."""
    if raw == 0:
        return 0
    sign = (raw >> 63) & 1
    exp = ((raw >> 52) & 0x7FF) - 1023
    mant = (raw & 0xFFFFFFFFFFFFF) | (1 << 52)
    if exp < 0:
        return 0
    if exp >= 52:
        result = mant << (exp - 52)
    else:
        result = mant >> (52 - exp)
    return -result if sign else result


def f64_to_raw(val: float) -> int:
    """Convert Python float to IEEE 754 u64 raw bits."""
    return struct.unpack("<Q", struct.pack("<d", val))[0]


CONST_1E7_RAW = 0x3E7AD7F29ABCAF48
CONST_ONE_RAW = 0x3FF0000000000000


def bpf_fee_to_correction(fee_val: int, is_subtract: bool) -> int:
    """Compute correction = 1.0 ± abs(fee_val)*1e-7 using BPF soft float chain.

    From the BPF trace, the computation is:
    1. Convert abs(fee_val) to double
    2. Multiply by 1e-7 using BPF soft float (fee_val is short mantissa)
    3. Compute 1.0 - result (or 1.0 + result) via bit manipulation

    The subtraction 1.0 - small uses a specialized path in BPF that's
    equivalent to inverting mantissa bits relative to 2^55.
    """
    abs_fee = abs(fee_val)
    if abs_fee == 0:
        return CONST_ONE_RAW

    fee_raw = f64_to_raw(float(abs_fee))

    fee_rate_raw = bpf_correction_mul(fee_raw, CONST_1E7_RAW)

    fee_rate = struct.unpack("<d", struct.pack("<Q", fee_rate_raw))[0]
    if is_subtract:
        return f64_to_raw(1.0 - fee_rate)
    else:
        return f64_to_raw(1.0 + fee_rate)


def _compute_single(amount_in, oracle_raw, fee_val, fee_cap):
    """Compute single-step output: input × oracle × correction."""
    if fee_val > fee_cap:
        fee_val = fee_cap
    if fee_val >= 0:
        corr_raw = bpf_fee_to_correction(fee_val, is_subtract=False)
    else:
        corr_raw = bpf_fee_to_correction(-fee_val, is_subtract=True)
    adj_raw = bpf_correction_mul(corr_raw, oracle_raw)
    result_raw = bpf_int_mul(adj_raw, amount_in)
    return bpf_f64_to_int(result_raw)


def _slot_diff(params, clock_slot):
    """Compute slot difference between clock and pool's last-update slot."""
    pool_slot = (
        struct.unpack_from("<Q", params.pool_data, 0xBC8)[0] if len(params.pool_data) > 0xBD0 else 0
    )
    return max(0, clock_slot - pool_slot) if clock_slot > 0 and pool_slot > 0 else 0


def _onset_multiplier(ss, onset_low, onset_high, ft, ft2):
    """Compute onset-based staleness multiplier.

    When onset_high > 0: use N-split formula (first N stale slots use ft,
    slots beyond N use ft2). N = onset_high - onset_low.
    When onset_high == 0 (field not set): all stale slots use ft only.
    Trace-verified:
      usd1_usdc Q2B sd=19 onset=(17,0) → onset_high=0 → ss*ft = 200000.
      dezxaz8z Q2B sd=9 onset=(3,3) → onset_high=3>0, N=0 → 0+ss*ft2 = 1500000.
    """
    if onset_high == 0:
        return ss * ft
    N = onset_high - onset_low
    return min(ss, N) * ft + max(0, ss - N) * ft2


def _multi_tier_token(
    amount_in,
    oracle_raw,
    params,
    is_b2q,
    slot_diff,
    fee_diff,
    fee_cap,
    clock_slot=0,
    use_jupiter=True,
):
    """Unified multi-tier pricing for ALL pool types (token, stablecoin, SOL, pBA8).

    Tier loop:
    1. Choose breakpoints: B2Q uses tier_out_alt, Q2B uses q2b_breakpoints
    2. For each segment: compute half (with staleness + fee_extra_b), determine fee
    3. Track cumulative output for vault-depletion gate
    4. Remainder: same logic with direction-specific overrides
    """
    vault_cap = params.quote_vault_balance if is_b2q else params.base_vault_balance
    is_sol = params.fee_threshold >= 500000
    is_stable = params.fee_denom == params.fee_denom_b
    has_extra = params.fee_extra_b > 0

    if use_jupiter:
        _large_swap = False
    elif is_b2q:
        oracle_bid_f = (
            struct.unpack("<d", struct.pack("<Q", params.oracle_bid_raw))[0]
            if params.oracle_bid_raw
            else 0.0
        )
        _large_swap = (amount_in * oracle_bid_f * 1_000_000) >= 4e15 if oracle_bid_f > 0 else False
    else:
        _large_swap = (amount_in * 1_000_000) >= 4e15

    def _tier_half_and_combined(tp, tier_idx):
        """Compute half for a tier — universal BPF formula (no pool-type branching).

        From BPF decompilation (FUN_ram_0002bbc8 lines 194-265):
          onset_low, onset_high = per-tier values from tier data array
          if onset_low != 0xFFFFFFFF and sd > onset_low:
              onset_mult = _onset_multiplier(sd - onset_low, ...)
          stale_factor = 1000000 + onset_mult

          bh = tier_param * fee_denom_b / 2000
          combined = bh + fee_extra_b
          staled = combined * stale_factor / 1000000
          half = staled * half_denom / 1000
          (half_denom = pool[0x3A8] when fdb matches, else fee_denom)
        """
        bh = params.fee_denom_b * tp // 2000
        combined = bh + params.fee_extra_b

        onset_mult = 0
        if tier_idx < len(params.tier_onsets):
            ol, oh = params.tier_onsets[tier_idx]
        elif params.tier_onsets:
            ol, oh = params.tier_onsets[0]
        else:
            ol, oh = 0, 0
        if ol != 0xFFFFFFFF and slot_diff > ol:
            ss = slot_diff - ol
            onset_mult = _onset_multiplier(ss, ol, oh, params.fee_threshold, params.fee_threshold_2)
        if onset_mult > 0:
            combined = combined * (1000000 + onset_mult) // 1000000

        half_denom = params.fee_denom
        mul = 5 if _large_swap else 1
        half = mul * half_denom * combined // 1000
        return half, combined

    _adj_active = clock_slot > 0 and params.adj_gate_slot == clock_slot
    if is_b2q:
        breakpoints = list(params.tier_out_alt)
        if _adj_active:
            for j, adj in enumerate(params.tier_out_adj):
                if j < len(breakpoints):
                    breakpoints[j] = max(0, breakpoints[j] - adj)
    else:
        breakpoints = list(params.q2b_breakpoints)
        if _adj_active:
            for j, adj in enumerate(params.q2b_adj):
                if j < len(breakpoints):
                    breakpoints[j] = max(0, breakpoints[j] - adj)

    tier_input = amount_in
    if is_b2q and params.extra_a_tier_total > 0:
        depth = params.extra_a_tier_total - params.base_vault_balance
        if 0 < depth < amount_in:
            tier_input = depth

    obs_a = params.extra_a_fee
    obs_b = params.extra_b_fee

    if is_b2q:
        if obs_a <= 0 and obs_b < 0:
            obs_a_val = -obs_b
            obs_b_val = obs_a
            obs_a_budget = max(0, params.quote_vault_balance - params.extra_a_skip_amount)
            obs_b_budget = 0
        else:
            obs_a_val = obs_a
            obs_b_val = obs_b
            obs_a_budget = max(0, params.extra_a_skip_amount - params.base_vault_balance)
            obs_b_budget = params.quote_vault_balance
    else:
        obs_a_val = -obs_a
        obs_b_val = obs_b
        obs_a_budget = max(0, params.base_vault_balance - params.extra_a_skip_amount)
        obs_b_budget = max(0, params.extra_a_skip_amount - params.quote_vault_balance)

    obs_a_active = obs_a_val > 0 and obs_a_budget > 0
    obs_b_active = obs_b_val > 0 and obs_b_budget > 0

    fee_diff_m = fee_diff

    remaining = tier_input if is_b2q else amount_in
    total_output = 0
    tier_idx = 0
    for i, bp in enumerate(breakpoints):
        if bp <= 0:
            tier_idx = i + 1
            continue
        if remaining <= bp:
            break
        remaining -= bp
        tp = params.tier_params[i] if i < len(params.tier_params) else 0
        half, _ = _tier_half_and_combined(tp, i)

        if obs_a_active:
            if is_b2q:
                obs_a_budget -= bp
            else:
                seg_raw = _compute_single(bp, oracle_raw, 0, fee_cap)
                obs_a_budget -= seg_raw
            if obs_a_budget <= 0:
                fee_diff_m -= obs_a_val
                fee_diff_m = max(-0x80000000, min(0x7FFFFFFF, fee_diff_m))
                obs_a_active = False

        if obs_b_active:
            if is_b2q:
                seg_raw = _compute_single(bp, oracle_raw, 0, fee_cap)
                obs_b_budget -= seg_raw
            else:
                obs_b_budget -= bp
            if obs_b_budget <= 0:
                fee_diff_m -= obs_b_val
                fee_diff_m = max(-0x80000000, min(0x7FFFFFFF, fee_diff_m))
                obs_b_active = False

        fee = fee_diff_m - half
        total_output += _compute_single(bp, oracle_raw, fee, fee_cap)
        tier_idx = i + 1

    if remaining > 0 and tier_idx < len(params.tier_params):
        tp_rem = params.tier_params[tier_idx]
        if obs_a_active:
            if is_b2q:
                obs_a_budget -= remaining
            else:
                seg_raw = _compute_single(remaining, oracle_raw, 0, fee_cap)
                obs_a_budget -= seg_raw
            if obs_a_budget <= 0:
                fee_diff_m -= obs_a_val
                fee_diff_m = max(-0x80000000, min(0x7FFFFFFF, fee_diff_m))
                obs_a_active = False

        if obs_b_active:
            if is_b2q:
                seg_raw = _compute_single(remaining, oracle_raw, 0, fee_cap)
                obs_b_budget -= seg_raw
            else:
                obs_b_budget -= remaining
            if obs_b_budget <= 0:
                fee_diff_m -= obs_b_val
                fee_diff_m = max(-0x80000000, min(0x7FFFFFFF, fee_diff_m))
                obs_b_active = False

        if not is_b2q and has_extra and params.tier0_param > 0 and not is_stable:
            bh_rem = params.fee_denom_b * tp_rem // 2000
            combined_r = bh_rem + params.fee_extra_b
            if slot_diff > 2:
                ss = slot_diff - 2
                ol0, oh0 = params.tier_onsets[0] if params.tier_onsets else (2, 2)
                mult = _onset_multiplier(ss, ol0, oh0, params.fee_threshold, params.fee_threshold_2)
                combined_r = combined_r * (1000000 + mult) // 1000000
            half_rem = params.fee_denom * combined_r // 1000
        else:
            half_rem, _ = _tier_half_and_combined(tp_rem, tier_idx)

        fee_rem = fee_diff_m - half_rem
        total_output += _compute_single(remaining, oracle_raw, fee_rem, fee_cap)

    return min(max(total_output, 0), vault_cap)


@dataclass
class ZeroFiPoolParams:
    """Decoded pool parameters for ZeroFi quoting."""

    oracle_ask_raw: int = 0
    oracle_bid_raw: int = 0
    oracle_ask: float = 0.0
    oracle_bid: float = 0.0
    fee_denom: int = 0
    fee_denom_jup: int = 0
    fee_denom_b: int = 0
    fee_extra_b: int = 0
    fee_threshold: int = 0
    fee_threshold_2: int = 0
    stale_threshold: int = 0
    stale_param: int = 0
    extra_skip_threshold: int = 0
    max_slot_diff: int = 0
    half_denom_ref: int = 0
    stale_param_ext: int = 0
    tier0_param: int = 0
    tier1_param: int = 0
    tier_params: list = field(default_factory=list)
    tier_onsets: list = field(default_factory=list)
    extra_a_fee: int = 0
    extra_b_fee: int = 0
    fee_diff_floor_b2q: int = 0
    fee_diff_floor_q2b: int = 0
    fee_cap_b2q: int = 0
    fee_cap_q2b: int = 0
    tier0_input: int = 0
    tier_inputs: list = field(default_factory=list)
    tier_out_ask: list = field(default_factory=list)
    tier_out_alt: list = field(default_factory=list)
    tier_out_adj: list = field(default_factory=list)
    base_vault_balance: int = 0
    quote_vault_balance: int = 0
    q2b_breakpoints: list = field(default_factory=list)
    q2b_adj: list = field(default_factory=list)
    split_point: int = 0
    split_offset: int = 0
    adj_gate_slot: int = 0
    extra_a_tier_total: int = 0
    extra_a_skip_amount: int = 0
    pool_data: bytes = b""
    extra_a_data: bytes = b""
    extra_b_data: bytes = b""


def load_account_from_cache(cache_dir: Path, pubkey: str) -> bytes:
    """Load raw account data from the simulator's JSON cache."""
    cache_file = cache_dir / f"{pubkey}.json"
    with open(cache_file) as f:
        cached = json.load(f)
    return base64.b64decode(cached["data"])


def get_cache_slot(cache_dir: Path, pubkey: str) -> int:
    """Get the RPC slot at which an account was cached."""
    cache_file = cache_dir / f"{pubkey}.json"
    with open(cache_file) as f:
        return json.load(f).get("slot", 0)


def decode_token_balance(data: bytes) -> int:
    """Read SPL token account balance at offset 0x40."""
    if len(data) >= 72:
        return struct.unpack_from("<Q", data, 64)[0]
    return 0


def decode_pool_params(
    pool_data: bytes,
    extra_a_data: bytes,
    extra_b_data: bytes,
    base_vault_data: bytes = b"",
    quote_vault_data: bytes = b"",
) -> ZeroFiPoolParams:
    """Decode all ZeroFi pool parameters from raw account data."""
    p = pool_data

    oracle_ask_raw = struct.unpack_from("<Q", p, 0xB68)[0] if len(p) > 0xB70 else 0
    oracle_bid_raw = struct.unpack_from("<Q", p, 0xB60)[0] if len(p) > 0xB68 else 0

    oracle_ask = struct.unpack_from("<d", p, 0xB68)[0] if len(p) > 0xB70 else 0.0
    oracle_bid = struct.unpack_from("<d", p, 0xB60)[0] if len(p) > 0xB68 else 0.0

    fee_denom = struct.unpack_from("<Q", p, 0x388)[0] if len(p) > 0x390 else 0
    fee_denom_jup = struct.unpack_from("<Q", p, 0x390)[0] if len(p) > 0x398 else 0
    fee_denom_b = struct.unpack_from("<Q", p, 0xB90)[0] if len(p) > 0xB98 else 0
    fee_extra_b = struct.unpack_from("<Q", p, 0xBA8)[0] if len(p) > 0xBB0 else 0
    fee_threshold = struct.unpack_from("<Q", p, 0x360)[0] if len(p) > 0x368 else 0
    fee_threshold_2 = struct.unpack_from("<Q", p, 0x368)[0] if len(p) > 0x370 else 0
    stale_threshold = struct.unpack_from("<I", p, 0x340)[0] if len(p) > 0x344 else 0
    stale_param = struct.unpack_from("<I", p, 0x344)[0] if len(p) > 0x348 else 0
    extra_skip_threshold = struct.unpack_from("<I", p, 0x34C)[0] if len(p) > 0x350 else 0
    max_slot_diff = struct.unpack_from("<I", p, 0x358)[0] if len(p) > 0x35C else 0
    half_denom_ref = struct.unpack_from("<Q", p, 0x3A8)[0] if len(p) > 0x3B0 else 0
    stale_param_ext = struct.unpack_from("<I", p, 0x354)[0] if len(p) > 0x358 else 0
    tier0_param = struct.unpack_from("<I", p, 0x120)[0] if len(p) > 0x124 else 0
    tier1_param = struct.unpack_from("<I", p, 0x158)[0] if len(p) > 0x15C else 0

    extra_a_fee = (
        struct.unpack_from("<i", extra_a_data, 0x358)[0] if len(extra_a_data) > 0x35C else 0
    )
    extra_b_fee = (
        struct.unpack_from("<i", extra_b_data, 0x358)[0] if len(extra_b_data) > 0x35C else 0
    )

    fee_diff_floor_b2q = struct.unpack_from("<i", p, 0x14C0)[0] if len(p) > 0x14C4 else 0
    fee_diff_floor_q2b = struct.unpack_from("<i", p, 0x14C4)[0] if len(p) > 0x14C8 else 0

    fee_cap_b2q = struct.unpack_from("<i", p, 0x14C8)[0] if len(p) > 0x14CC else 0
    fee_cap_q2b = struct.unpack_from("<i", p, 0x14CC)[0] if len(p) > 0x14D0 else 0

    tier0_input = struct.unpack_from("<Q", p, 0x110)[0] if len(p) > 0x118 else 0

    tier_inputs = []
    tier_out_ask = []
    tier_params = []
    tier_onsets = []
    for i in range(10):
        off_in = 0x110 + i * 0x38
        off_out = 0xFA0 + i * 0x40
        off_param = 0x120 + i * 0x38
        off_onset = 0x118 + i * 0x38
        if len(p) > off_in + 8:
            t_in = struct.unpack_from("<Q", p, off_in)[0]
            if t_in > 0:
                tier_inputs.append(t_in)
            else:
                break
        if len(p) > off_out + 8:
            tier_out_ask.append(struct.unpack_from("<Q", p, off_out)[0])
        if len(p) > off_param + 4:
            tier_params.append(struct.unpack_from("<I", p, off_param)[0])
        if len(p) > off_onset + 8:
            raw = struct.unpack_from("<Q", p, off_onset)[0]
            tier_onsets.append((raw & 0xFFFFFFFF, (raw >> 32) & 0xFFFFFFFF))

    tier_out_alt = []
    tier_out_adj = []
    for i in range(10):
        off_alt = 0xFA8 + i * 0x40
        off_adj = 0xFB0 + i * 0x40
        if len(p) > off_alt + 8:
            tier_out_alt.append(struct.unpack_from("<Q", p, off_alt)[0])
        if len(p) > off_adj + 8:
            tier_out_adj.append(struct.unpack_from("<Q", p, off_adj)[0])

    q2b_breakpoints = []
    q2b_adj = []
    for i in range(10):
        off_q2b = 0x1228 + i * 0x40
        off_adj = 0x1230 + i * 0x40
        if len(p) > off_q2b + 8:
            val = struct.unpack_from("<Q", p, off_q2b)[0]
            if val > 0:
                q2b_breakpoints.append(val)
                adj = struct.unpack_from("<Q", p, off_adj)[0] if len(p) > off_adj + 8 else 0
                q2b_adj.append(adj)
            else:
                break

    split_point = struct.unpack_from("<Q", p, 0x1228)[0] if len(p) > 0x1230 else 0
    split_offset = struct.unpack_from("<Q", p, 0x1230)[0] if len(p) > 0x1238 else 0

    adj_gate_slot = struct.unpack_from("<Q", p, 0x1918)[0] if len(p) > 0x1920 else 0

    extra_a_tier_total = (
        struct.unpack_from("<Q", extra_a_data, 0x1D8)[0] if len(extra_a_data) > 0x1E0 else 0
    )
    extra_a_skip_amount = (
        struct.unpack_from("<Q", extra_a_data, 0x1E0)[0] if len(extra_a_data) > 0x1E8 else 0
    )

    return ZeroFiPoolParams(
        oracle_ask_raw=oracle_ask_raw,
        oracle_bid_raw=oracle_bid_raw,
        oracle_ask=oracle_ask,
        oracle_bid=oracle_bid,
        fee_denom=fee_denom,
        fee_denom_jup=fee_denom_jup,
        fee_denom_b=fee_denom_b,
        fee_extra_b=fee_extra_b,
        fee_threshold=fee_threshold,
        fee_threshold_2=fee_threshold_2,
        stale_threshold=stale_threshold,
        stale_param=stale_param,
        extra_skip_threshold=extra_skip_threshold,
        max_slot_diff=max_slot_diff,
        half_denom_ref=half_denom_ref,
        stale_param_ext=stale_param_ext,
        tier0_param=tier0_param,
        tier1_param=tier1_param,
        tier_params=tier_params,
        tier_onsets=tier_onsets,
        extra_a_fee=extra_a_fee,
        extra_b_fee=extra_b_fee,
        fee_diff_floor_b2q=fee_diff_floor_b2q,
        fee_diff_floor_q2b=fee_diff_floor_q2b,
        fee_cap_b2q=fee_cap_b2q,
        fee_cap_q2b=fee_cap_q2b,
        tier0_input=tier0_input,
        tier_inputs=tier_inputs,
        tier_out_ask=tier_out_ask,
        tier_out_alt=tier_out_alt,
        tier_out_adj=tier_out_adj,
        q2b_breakpoints=q2b_breakpoints,
        q2b_adj=q2b_adj,
        split_point=split_point,
        split_offset=split_offset,
        adj_gate_slot=adj_gate_slot,
        extra_a_tier_total=extra_a_tier_total,
        extra_a_skip_amount=extra_a_skip_amount,
        base_vault_balance=decode_token_balance(base_vault_data),
        quote_vault_balance=decode_token_balance(quote_vault_data),
        pool_data=pool_data,
        extra_a_data=extra_a_data,
        extra_b_data=extra_b_data,
    )


def get_quote(
    params: ZeroFiPoolParams,
    amount_in: int,
    is_base_to_quote: bool,
    clock_slot: int = 0,
    debug: bool = False,
    use_jupiter: bool = True,
) -> int:
    """Compute the ZeroFi swap output amount using exact BPF soft float."""
    if amount_in <= 0:
        return 0

    if use_jupiter and params.fee_denom_jup > 0:
        from dataclasses import replace

        params = replace(params, fee_denom=params.fee_denom_jup)

    slot_diff = _slot_diff(params, clock_slot)
    if params.max_slot_diff > 0 and slot_diff >= params.max_slot_diff:
        return 0

    if is_base_to_quote and params.extra_a_tier_total > 0:
        if params.extra_a_tier_total <= params.base_vault_balance:
            return 0

    is_stable = params.fee_denom == params.fee_denom_b
    is_token = not is_stable and params.fee_threshold < 500000 and params.fee_extra_b == 0
    if is_base_to_quote:
        oracle_raw = params.oracle_bid_raw
        vault_cap = params.quote_vault_balance
        fee_diff = params.extra_a_fee - params.extra_b_fee
        fee_cap = params.fee_cap_b2q
    else:
        oracle_raw = params.oracle_ask_raw
        vault_cap = params.base_vault_balance
        fee_diff = params.extra_b_fee - params.extra_a_fee
        fee_cap = params.fee_cap_q2b

    if is_token:
        floor = params.fee_diff_floor_b2q if is_base_to_quote else params.fee_diff_floor_q2b
        if fee_diff < floor:
            fee_diff = floor
        else:
            fee_diff -= 150
    else:
        fee_diff -= 150

    return _multi_tier_token(
        amount_in,
        oracle_raw,
        params,
        is_base_to_quote,
        slot_diff,
        fee_diff,
        fee_cap,
        clock_slot,
        use_jupiter=use_jupiter,
    )


def load_pool_from_config(config_path: Path, cache_dir: Path) -> ZeroFiPoolParams:
    """Load pool params from a test fixture config + cached accounts."""
    with open(config_path) as f:
        cfg = json.load(f)
    pool_data = load_account_from_cache(cache_dir, cfg["id"])
    extra_a = load_account_from_cache(cache_dir, cfg["extraA"])
    extra_b = load_account_from_cache(cache_dir, cfg["extraB"])
    base_vault = load_account_from_cache(cache_dir, cfg["baseVault"])
    quote_vault = load_account_from_cache(cache_dir, cfg["quoteVault"])
    return decode_pool_params(pool_data, extra_a, extra_b, base_vault, quote_vault)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="ZeroFi quoter")
    ap.add_argument("--pool", required=True, help="Pool config JSON path")
    ap.add_argument("--input", type=int, required=True, help="Input amount (native units)")
    ap.add_argument("--direction", choices=["b2q", "q2b"], required=True)
    ap.add_argument("--cache-dir", type=Path, default=Path("account_cache"))
    ap.add_argument("--debug", action="store_true")
    ap.add_argument(
        "--use-jupiter",
        action="store_true",
        help="Use Jupiter fee path (swap fee_denom → pool[0x390])",
    )
    args = ap.parse_args()

    params = load_pool_from_config(Path(args.pool), args.cache_dir)
    slot = get_cache_slot(args.cache_dir, json.load(open(args.pool))["id"])
    is_b2q = args.direction == "b2q"
    result = get_quote(
        params,
        args.input,
        is_base_to_quote=is_b2q,
        clock_slot=slot,
        debug=args.debug,
        use_jupiter=args.use_jupiter,
    )
    print(f"Output: {result}")
