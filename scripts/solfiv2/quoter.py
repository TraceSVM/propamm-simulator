#!/usr/bin/env python3
"""SolFi V2 reverse-engineered quoter (generalized for all active pools).

Reads ALL parameters from on-chain account data (pool, oracle, orderbook, vaults).

Quote formula (both directions):
  1. Compute correction from vault imbalance (truncation toward zero)
  2. Adjust oracle price: adj_oracle = oracle * (10^7 + correction) / 10^7
  3. B2Q: raw = input * adj_oracle / divisor
     Q2B: raw = input * divisor / adj_oracle
  4. t3_fee = table3_interp(Table3, oracle_age) (staleness-based widening factor)
  5. Widening = s4_offset + baseMult * tw * t3_fee // 1_000_000
  6. Fee = int(f32(direction_offset + widening) + f32(base_spread))
  7. Output = raw * (10^7 - fee) / 10^7

Pool config JSON fields:
  - id, mintA, mintB, oracle, orderbook, vaultA, vaultB: account pubkeys
"""

import argparse
import base64
import csv
import json
import struct
import sys

ORACLE_XOR_KEY = bytes(
    [
        0xFF,
        0xAA,
        0x55,
        0xCC,
        0x33,
        0xF0,
        0x0F,
        0x99,
        0x66,
        0x11,
        0xEE,
        0x77,
        0x88,
        0x22,
        0xDD,
        0x44,
        0xBB,
        0x55,
        0xAA,
        0xFF,
        0x00,
        0x33,
        0xCC,
        0x66,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x99,
        0x77,
        0x11,
        0xEE,
        0x22,
        0xDD,
        0x88,
        0x44,
        0x55,
        0xAA,
        0xFF,
        0x00,
        0xCC,
        0x33,
        0x66,
        0x99,
        0x00,
        0x00,
        0x11,
        0x22,
        0x33,
        0x44,
        0x55,
        0x66,
        0x77,
        0x88,
        0x99,
        0xAA,
        0xBB,
        0xCC,
        0xDD,
        0xEE,
        0xFF,
        0x00,
        0xAA,
        0x55,
        0x33,
        0xCC,
        0x66,
        0x99,
        0x12,
        0x34,
        0x56,
        0x78,
        0x9A,
        0xBC,
        0xDE,
        0xF0,
        0x12,
        0x34,
        0x56,
        0x78,
        0x9A,
        0xBC,
        0xDE,
        0xF0,
        0x12,
        0x34,
        0x56,
        0x78,
        0x9A,
        0xBC,
        0xDE,
        0xF0,
        0x12,
        0x34,
        0x56,
        0x78,
        0x9A,
        0xBC,
        0xDE,
        0xF0,
        0x12,
        0x34,
        0x56,
        0x78,
        0x9A,
        0xBC,
        0xDE,
        0xF0,
        0x12,
        0x34,
        0x56,
        0x78,
        0x9A,
        0xBC,
        0xDE,
        0xF0,
        0x12,
        0x34,
        0x56,
        0x78,
        0x9A,
        0xBC,
        0xDE,
        0xF0,
        0x12,
        0x34,
        0x56,
        0x78,
        0x9A,
        0xBC,
        0xDE,
        0xF0,
        0x12,
        0x34,
        0x56,
        0x78,
        0x9A,
        0xBC,
        0xDE,
        0xF0,
        0x12,
        0x34,
        0x56,
        0x78,
        0x9A,
        0xBC,
        0xDE,
        0xF0,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
    ]
)
assert len(ORACLE_XOR_KEY) == 168


def f32_add(a, b):
    """Exact f32 addition as done on-chain (software float)."""
    fa = struct.unpack("f", struct.pack("f", float(a)))[0]
    fb = struct.unpack("f", struct.pack("f", float(b)))[0]
    return int(struct.unpack("f", struct.pack("f", fa + fb))[0])


def load_account_data(path):
    with open(path) as f:
        acc = json.load(f)
    data = acc["data"]
    if isinstance(data, list):
        return base64.b64decode(data[0])
    return base64.b64decode(data)


def decrypt_oracle(oracle_data):
    """Decrypt the full 168-byte oracle account using the XOR key."""
    decrypted = bytearray(oracle_data[:168])
    for i in range(168):
        decrypted[i] ^= ORACLE_XOR_KEY[i]
    return bytes(decrypted)


def decode_oracle_price(oracle_data):
    """Extract oracle price from decrypted oracle data at offset 0x08."""
    dec = decrypt_oracle(oracle_data)
    return struct.unpack_from("<Q", dec, 0x08)[0]


def get_oracle_divisor(oracle_data):
    """Divisor = 10^(raw_byte0 + 1). Typically 10^11 for all active pools."""
    return 10 ** (oracle_data[0] + 1)


def read_oracle_q2b_offset(oracle_data):
    """Extract q2bOffset from decrypted oracle at offset 0x38 (u32)."""
    return struct.unpack_from("<I", decrypt_oracle(oracle_data), 0x38)[0]


def read_oracle_b2q_offset(oracle_data):
    """Extract b2qOffset from decrypted oracle at offset 0x3C (u32)."""
    return struct.unpack_from("<I", decrypt_oracle(oracle_data), 0x3C)[0]


def read_oracle_base_mult(oracle_data):
    """Extract baseMult from decrypted oracle at offset 0x20 (u64)."""
    return struct.unpack_from("<Q", decrypt_oracle(oracle_data), 0x20)[0]


def read_oracle_update_slot(oracle_data):
    """Extract oracle update slot from decrypted oracle at offset 0x10 (u64)."""
    return struct.unpack_from("<Q", decrypt_oracle(oracle_data), 0x10)[0]


def read_pool_last_slot(pool_data):
    """Read pool lastSlot from offset 0x010 (u64)."""
    return struct.unpack_from("<Q", pool_data, 0x010)[0]


def read_pool_params(pool_data):
    """Read dynamic pool parameters from known offsets."""
    return {
        "vault_adj_mult": struct.unpack_from("<Q", pool_data, 0x0510)[0],
        "divisor2": struct.unpack_from("<Q", pool_data, 0x0518)[0],
    }


def read_tier_table(pool_data, base_offset):
    """Read tier table: 7 boundaries (u64), 8 fees (u64)."""
    boundaries = [struct.unpack_from("<Q", pool_data, base_offset + i * 8)[0] for i in range(7)]
    fees = [struct.unpack_from("<Q", pool_data, base_offset + 56 + i * 8)[0] for i in range(8)]
    return boundaries, fees


def read_s4_table(pool_data):
    """Read S4 table: boundaries (0x470), fees (0x4B0), count (0x4F0)."""
    count = struct.unpack_from("<Q", pool_data, 0x04F0)[0]
    boundaries = [struct.unpack_from("<Q", pool_data, 0x0470 + i * 8)[0] for i in range(count)]
    fees = [struct.unpack_from("<Q", pool_data, 0x04B0 + i * 8)[0] for i in range(count)]
    return boundaries, fees, count


def read_table3(pool_data):
    """Read Table3: boundaries (0x3E8), fees (0x428), count (0x468)."""
    count = struct.unpack_from("<Q", pool_data, 0x0468)[0]
    boundaries = [struct.unpack_from("<Q", pool_data, 0x3E8 + i * 8)[0] for i in range(count)]
    fees = [struct.unpack_from("<Q", pool_data, 0x0428 + i * 8)[0] for i in range(count)]
    return boundaries, fees, count


def read_table3_fees(pool_data):
    """Read Table3 fees (0x428) and count (0x468)."""
    count = struct.unpack_from("<Q", pool_data, 0x0468)[0]
    fees = [struct.unpack_from("<Q", pool_data, 0x0428 + i * 8)[0] for i in range(count)]
    return fees, count


def read_base_spread_from_orderbook(orderbook_data, offset=None, use_jupiter=True):
    """Read baseSpread from orderbook account data.

    If offset is provided, reads f32 at that exact byte offset (legacy).
    Otherwise, uses the dynamic formula based on tree node count and the
    caller path (`use_jupiter`).
    """
    if offset is None:
        from parse_orderbook import get_base_spread

        return get_base_spread(orderbook_data, use_jupiter=use_jupiter)
    return int(struct.unpack_from("<f", orderbook_data, offset)[0])


def read_vault_amount(vault_data):
    return struct.unpack_from("<Q", vault_data, 64)[0]


def table3_interp(boundaries, fees, count, slot_diff):
    """Interpolate Table3 to get widening factor based on slot staleness.

    Walks boundaries to find bracket, then linearly interpolates between
    adjacent fee entries with rounding: (diff * frac + span//2) // span.
    """
    if count == 0:
        return 0
    n = count - 1
    if n == 0:
        return fees[0]
    lower_bound = boundaries[0]
    if lower_bound >= slot_diff:
        return fees[0]
    for i in range(1, count):
        upper_bound = boundaries[i]
        if upper_bound <= slot_diff:
            if i == n:
                return fees[n]
            lower_bound = upper_bound
            continue
        fee_low = fees[i - 1]
        fee_high = fees[i]
        span = upper_bound - lower_bound
        return ((fee_high - fee_low) * (slot_diff - lower_bound) + (span >> 1)) // span + fee_low
    return fees[n]


def _get_table3_bracket(boundaries, count, value):
    """Find which bracket value falls in (upper boundary index)."""
    if count <= 1:
        return 0
    lower_bound = boundaries[0]
    if lower_bound >= value:
        return 0
    n = count - 1
    for i in range(1, count):
        upper_bound = boundaries[i]
        if upper_bound <= value:
            if i == n:
                return n
            lower_bound = upper_bound
            continue
        return i
    return n


def tier_interp(amount, boundaries, fees):
    """Linear interpolation across tier segments with implicit zero lower bound."""
    if amount <= 0:
        return fees[0]
    ext_bounds = [0] + boundaries
    for i in range(len(ext_bounds) - 1):
        if amount <= ext_bounds[i + 1]:
            lo_b, hi_b = ext_bounds[i], ext_bounds[i + 1]
            lo_f, hi_f = fees[i], fees[i + 1]
            span = hi_b - lo_b
            return lo_f + ((hi_f - lo_f) * (amount - lo_b) + span // 2) // span
    return fees[-1]


def s4_fee_lookup(level, s4_bounds, s4_fees, s4_count):
    """Interpolated lookup in S4 table (same as table3_interp)."""
    return table3_interp(s4_bounds, s4_fees, s4_count, level)


def compute_correction(oracle_price, vault_a, vault_b, divisor, params):
    """Compute vault correction from imbalance with truncation toward zero.

    Returns (signed_correction, magnitude).  Does NOT apply the correction cap
    (that is done in read_quote_params where oracle_thresh is available).
    """
    approx_quot = (vault_a * oracle_price) // divisor
    imbalance = vault_b - approx_quot
    vault_adj_mult = params["vault_adj_mult"]
    divisor2 = params["divisor2"]
    magnitude = abs(imbalance) * vault_adj_mult // (2 * divisor2)
    signed = magnitude if imbalance >= 0 else -magnitude
    return signed, magnitude


def compute_widening(tw, t3_fee, base_mult, s4_offset=0):
    """Compute widening: s4_offset + t3_fee * tw * base_mult // 1_000_000."""
    return s4_offset + t3_fee * tw * base_mult // 1_000_000


def compute_t3_fee(pool_data, oracle_age):
    """Compute t3_fee by interpolating Table3 with oracle_age."""
    t3_bounds, t3_fees, t3_count = read_table3(pool_data)
    return table3_interp(t3_bounds, t3_fees, t3_count, oracle_age)


def compute_oracle_age(cache_slot, oracle_data):
    """oracle_age = max(0, cache_slot - oracle_update_slot)."""
    oracle_update_slot = read_oracle_update_slot(oracle_data)
    return max(0, cache_slot - oracle_update_slot)


def get_t3_fee(pool_data, factor_level):
    """Get the raw Table3 fee at the given factor level."""
    t3_fees, t3_count = read_table3_fees(pool_data)
    if factor_level >= t3_count:
        factor_level = t3_count - 1
    return t3_fees[factor_level]


def compute_s4_level(pool_data, oracle_age):
    """Compute Section4 fee level: max(0, table3_bracket(oracle_age) - 1)."""
    t3_bounds, _, t3_count = read_table3(pool_data)
    bracket = _get_table3_bracket(t3_bounds, t3_count, oracle_age)
    return max(0, bracket - 1)


def read_quote_params(
    pool_data,
    oracle_data,
    orderbook_data,
    vault_a_data,
    vault_b_data,
    cache_slot,
    use_jupiter=True,
):
    """Read all parameters needed for quoting from raw account data.

    Returns a dict with all named parameters. This is a pure data extraction
    step — no quoting logic or conditions.
    """
    oracle_price = decode_oracle_price(oracle_data)
    divisor = get_oracle_divisor(oracle_data)
    base_mult = read_oracle_base_mult(oracle_data)
    q2b_offset = read_oracle_q2b_offset(oracle_data)
    b2q_offset = read_oracle_b2q_offset(oracle_data)
    oracle_update_slot = read_oracle_update_slot(oracle_data)

    base_spread = read_base_spread_from_orderbook(orderbook_data, use_jupiter=use_jupiter)

    vault_a = read_vault_amount(vault_a_data)
    vault_b = read_vault_amount(vault_b_data)

    pool_last_slot = read_pool_last_slot(pool_data)
    params = read_pool_params(pool_data)
    vault_adj_mult = params["vault_adj_mult"]
    divisor2 = params["divisor2"]
    correction_threshold = struct.unpack_from("<Q", pool_data, 0x508)[0]
    oracle_thresh = struct.unpack_from("<Q", pool_data, 0x538)[0]
    max_fee = struct.unpack_from("<Q", pool_data, 0x530)[0]
    correction_cap_neg = struct.unpack_from("<Q", pool_data, 0x520)[0]
    correction_cap_pos = struct.unpack_from("<Q", pool_data, 0x528)[0]
    effective_level = struct.unpack_from("<I", pool_data, 0x0504)[0]
    s4_flag_raw = struct.unpack_from("<I", pool_data, 0x500)[0]
    s4_corr_delta = struct.unpack_from("<I", pool_data, 0x510)[0]
    pool_adj_slot = struct.unpack_from("<Q", pool_data, 0x548)[0]

    s4_bounds, s4_fees, s4_count = read_s4_table(pool_data)
    s4_age_threshold = s4_bounds[1] if s4_count >= 2 else 0

    pool_stored_oracle = struct.unpack_from("<Q", pool_data, 0x2D0)[0]
    oracle_current_0x18 = struct.unpack_from("<Q", oracle_data, 0x18)[0]

    bounds_set1, fees_set1 = read_tier_table(pool_data, 0x2E0)
    bounds_set2, fees_set2 = read_tier_table(pool_data, 0x368)

    effective_slot = max(cache_slot, pool_last_slot)
    oracle_age = max(0, effective_slot - oracle_update_slot)
    pool_age = effective_slot - pool_last_slot

    approx_quot = (vault_a * oracle_price) // divisor
    imbalance = vault_b - approx_quot
    correction_mag = abs(imbalance) * vault_adj_mult // (2 * divisor2)
    if correction_mag > oracle_thresh:
        cap = correction_cap_neg if imbalance < 0 else correction_cap_pos
        correction_mag = min(correction_mag, cap)
    correction = correction_mag if imbalance >= 0 else -correction_mag
    adj_oracle = oracle_price * (10**7 + correction) // 10**7

    t3_fee = compute_t3_fee(pool_data, oracle_age)

    return {
        "oracle_price": oracle_price,
        "divisor": divisor,
        "base_mult": base_mult,
        "q2b_offset": q2b_offset,
        "b2q_offset": b2q_offset,
        "oracle_update_slot": oracle_update_slot,
        "base_spread": base_spread,
        "vault_a": vault_a,
        "vault_b": vault_b,
        "pool_last_slot": pool_last_slot,
        "vault_adj_mult": vault_adj_mult,
        "divisor2": divisor2,
        "correction_threshold": correction_threshold,
        "oracle_thresh": oracle_thresh,
        "correction_cap_neg": correction_cap_neg,
        "correction_cap_pos": correction_cap_pos,
        "max_fee": max_fee,
        "effective_level": effective_level,
        "s4_flag_raw": s4_flag_raw,
        "s4_corr_delta": s4_corr_delta,
        "pool_adj_slot": pool_adj_slot,
        "pool_stored_oracle": pool_stored_oracle,
        "oracle_current_0x18": oracle_current_0x18,
        "s4_bounds": s4_bounds,
        "s4_fees": s4_fees,
        "s4_count": s4_count,
        "s4_age_threshold": s4_age_threshold,
        "bounds_set1": bounds_set1,
        "fees_set1": fees_set1,
        "bounds_set2": bounds_set2,
        "fees_set2": fees_set2,
        "effective_slot": effective_slot,
        "oracle_age": oracle_age,
        "pool_age": pool_age,
        "approx_quot": approx_quot,
        "imbalance": imbalance,
        "correction_mag": correction_mag,
        "correction": correction,
        "adj_oracle": adj_oracle,
        "t3_fee": t3_fee,
    }


def compute_q2b_s4(p):
    """Compute Q2B S4 staleness fee.

    Returns the S4 fee amount (0 if not applicable).
    Uses s4_flag_raw for the fee lookup level.

    The core gate is simple: the pool stores a snapshot of oracle data at
    offset 0x2D0 (copied from oracle_raw[0x18]). S4 applies iff this stored
    value differs from the current oracle value — meaning the oracle has
    genuinely updated with new data, not just bumped its slot.
    """
    flag = p["s4_flag_raw"]
    if flag <= 0:
        return 0

    if p["pool_last_slot"] < p["oracle_update_slot"]:
        return 0

    if p["pool_stored_oracle"] != p["oracle_current_0x18"]:
        return 0

    return s4_fee_lookup(flag, p["s4_bounds"], p["s4_fees"], p["s4_count"])


def compute_b2q_s4(p):
    """Compute B2Q S4 staleness fee.

    Returns the S4 fee amount (0 if not applicable).
    Uses effective_level for the fee lookup level.

    Same core gate as Q2B: the pool stores oracle data at 0x2D0.
    S4 applies when stored == current (oracle stale / unchanged).
    """
    effective_level = p["effective_level"]
    if effective_level == 0:
        return 0

    if p["pool_last_slot"] < p["oracle_update_slot"]:
        return 0

    if p["pool_stored_oracle"] != p["oracle_current_0x18"]:
        return 0

    return s4_fee_lookup(effective_level, p["s4_bounds"], p["s4_fees"], p["s4_count"])


def compute_oracle_skip(p):
    """Compute oracle skip flags for both directions.

    When skip=True, use raw oracle_price instead of vault-adjusted adj_oracle.
    Returns (b2q_skip, q2b_skip).
    """
    correction = p["correction"]
    correction_negligible = abs(correction) <= p["correction_threshold"]
    pool_current = p["pool_age"] == 0
    pool_ahead = p["pool_last_slot"] > p["oracle_update_slot"]
    pool_behind = p["pool_last_slot"] < p["oracle_update_slot"]
    oracle_age = p["oracle_age"]
    s4_age_threshold = p["s4_age_threshold"]
    pool_oracle_gap = max(0, p["oracle_update_slot"] - p["pool_last_slot"])
    fresh_sync = oracle_age == 0 and pool_oracle_gap <= s4_age_threshold
    correction_exceeds_strict = p["correction_mag"] > p["oracle_thresh"]

    b2q_skip = (
        correction > 0
        and p["pool_last_slot"] <= p["pool_adj_slot"]
        and pool_current
        and (not pool_behind or correction_negligible or fresh_sync)
        and (correction_exceeds_strict or p["s4_flag_raw"] > 0 or (fresh_sync or pool_ahead))
    )

    pool_behind_gap = p["oracle_update_slot"] - p["pool_last_slot"] if pool_behind else 0
    q2b_skip = (
        correction < 0
        and p["pool_last_slot"] <= p["pool_adj_slot"]
        and pool_current
        and (
            pool_ahead
            or (p["effective_level"] > 0 and pool_behind_gap <= s4_age_threshold)
            or correction_negligible
            or fresh_sync
        )
    )

    return b2q_skip, q2b_skip


def compute_fee(direction_offset, widening, eff_base_spread, max_fee):
    """Compute fee from widening and base_spread with f32 addition and cap."""
    fee_before = direction_offset + widening
    if fee_before > 999999:
        fee = min(fee_before, 1000000)
    else:
        fee = f32_add(fee_before, eff_base_spread)
    if fee > max_fee:
        fee = max_fee
    return fee


def full_quote(
    pool_data,
    oracle_data,
    orderbook_data,
    vault_a_data,
    vault_b_data,
    cache_slot,
    input_amount,
    direction,
    cfg=None,
    debug=False,
    use_jupiter=True,
):
    """Compute a full quote reading all state from raw account data.

    Returns (output_amount, debug_trace) where debug_trace is a list of
    (name, value) tuples when debug=True, else None.
    """
    p = read_quote_params(
        pool_data,
        oracle_data,
        orderbook_data,
        vault_a_data,
        vault_b_data,
        cache_slot,
        use_jupiter=use_jupiter,
    )

    dt = []

    def D(name, value):
        if debug:
            dt.append((name, value))
        return value

    D("oracle_price", p["oracle_price"])
    D("divisor", p["divisor"])
    D("vault_a", p["vault_a"])
    D("vault_b", p["vault_b"])
    D("vault_adj_mult", p["vault_adj_mult"])
    D("divisor2", p["divisor2"])
    D("base_mult", p["base_mult"])
    D("q2b_offset", p["q2b_offset"])
    D("b2q_offset", p["b2q_offset"])
    D("base_spread", p["base_spread"])
    D("pool_last_slot", p["pool_last_slot"])
    D("effective_slot", p["effective_slot"])
    D("oracle_update_slot", p["oracle_update_slot"])
    D("oracle_age", p["oracle_age"])
    D("pool_age", p["pool_age"])
    D("pool_ahead", p["pool_last_slot"] > p["oracle_update_slot"])
    D(
        "all_slots_match",
        p["pool_last_slot"] == p["oracle_update_slot"]
        and p["effective_slot"] == p["oracle_update_slot"],
    )
    D("approx_quot", p["approx_quot"])
    D("imbalance", p["imbalance"])
    D("correction_mag", p["correction_mag"])
    D("correction", p["correction"])
    D("adj_oracle", p["adj_oracle"])
    D("correction_threshold", p["correction_threshold"])
    correction_negligible = abs(p["correction"]) <= p["correction_threshold"]
    D("correction_negligible", correction_negligible)
    D("oracle_thresh", p["oracle_thresh"])
    D("max_fee", p["max_fee"])
    D("effective_level", p["effective_level"])
    D("s4_flag_raw", p["s4_flag_raw"])
    D("s4_count", p["s4_count"])
    D("s4_age_threshold", p["s4_age_threshold"])
    D("s4_corr_delta", p["s4_corr_delta"])
    D("t3_fee", p["t3_fee"])
    D("correction_exceeds", p["correction_mag"] * 2 > p["oracle_thresh"])
    D("correction_exceeds_strict", p["correction_mag"] > p["oracle_thresh"])
    D("pool_behind", p["pool_last_slot"] < p["oracle_update_slot"])

    spread_zeroed = correction_negligible and p["correction_threshold"] > p["oracle_thresh"]
    eff_base_spread = D("eff_base_spread", 0 if spread_zeroed else p["base_spread"])
    D("pool_adj_slot", p["pool_adj_slot"])

    q2b_s4 = D("q2b_s4", compute_q2b_s4(p))

    b2q_skip, q2b_skip = compute_oracle_skip(p)

    D("b2q_skip", b2q_skip)
    D("q2b_skip", q2b_skip)

    b2q_s4 = D("b2q_s4", compute_b2q_s4(p))

    if direction == "b2q":
        use_oracle = D("use_oracle", p["oracle_price"] if b2q_skip else p["adj_oracle"])
    else:
        use_oracle = D("use_oracle", p["oracle_price"] if q2b_skip else p["adj_oracle"])

    if direction == "b2q":
        dir_offset = D("direction_offset", p["b2q_offset"])
        raw = D("raw", (input_amount * use_oracle) // p["divisor"])
        tw = D("tw", tier_interp(raw, p["bounds_set2"], p["fees_set2"]))
        widening = D("widening", compute_widening(tw, p["t3_fee"], p["base_mult"], b2q_s4))
        fee = D("fee", compute_fee(dir_offset, widening, eff_base_spread, p["max_fee"]))
        fee_factor = D("fee_factor", 10**7 - fee)
        out = D("output_before_cap", raw * fee_factor // 10**7)
        output = D("output", min(out, p["vault_b"]))
    else:
        dir_offset = D("direction_offset", p["q2b_offset"])
        tw = D("tw", tier_interp(input_amount, p["bounds_set1"], p["fees_set1"]))
        widening = D("widening", compute_widening(tw, p["t3_fee"], p["base_mult"], q2b_s4))
        fee = D("fee", compute_fee(dir_offset, widening, eff_base_spread, p["max_fee"]))
        fee_factor = D("fee_factor", 10**7 - fee)
        raw = D("raw", (input_amount * p["divisor"]) // use_oracle)
        out = D("output_before_cap", raw * fee_factor // 10**7)
        output = D("output", min(out, p["vault_a"]))

    return output, dt if debug else None


def quote_b2q(
    input_amount,
    adj_oracle,
    divisor,
    base_spread,
    base_mult,
    t3_fee,
    bounds_set2,
    fees_set2,
    s4_offset=0,
    direction_offset=0,
):
    """Base to Quote direction (legacy interface)."""
    raw = (input_amount * adj_oracle) // divisor
    tw = tier_interp(raw, bounds_set2, fees_set2)
    widening = compute_widening(tw, t3_fee, base_mult, s4_offset)
    fee = f32_add(direction_offset + widening, base_spread)
    return raw * (10**7 - fee) // 10**7


def quote_q2b(
    input_amount,
    adj_oracle,
    divisor,
    base_spread,
    base_mult,
    t3_fee,
    bounds_set1,
    fees_set1,
    s4_offset=0,
    direction_offset=0,
):
    """Quote to Base direction (legacy interface)."""
    raw = (input_amount * divisor) // adj_oracle
    tw = tier_interp(input_amount, bounds_set1, fees_set1)
    widening = compute_widening(tw, t3_fee, base_mult, s4_offset)
    fee = f32_add(direction_offset + widening, base_spread)
    return raw * (10**7 - fee) // 10**7


def main():
    parser = argparse.ArgumentParser(description="SolFi V2 quoter (generalized)")
    parser.add_argument("--config", required=True, help="Pool JSON config")
    parser.add_argument("--input", type=int, help="Input amount")
    parser.add_argument("--direction", choices=["b2q", "q2b"], required=True)
    parser.add_argument("--cache-dir", default="account_cache")
    parser.add_argument("--input-csv", help="Input CSV with amounts")
    parser.add_argument("--output", default=None, help="Output CSV path")
    parser.add_argument("--base-spread", type=int, help="Override baseSpread")
    parser.add_argument("--base-mult", type=int, help="Override baseMult")
    parser.add_argument("--level", type=int, help="Override effective fee level")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    with open(args.config) as f:
        pool = json.load(f)

    pool_id = pool["id"]
    cache = args.cache_dir

    pool_data = load_account_data(f"{cache}/{pool_id}.json")
    oracle_data = load_account_data(f"{cache}/{pool['oracle']}.json")
    vault_a_data = load_account_data(f"{cache}/{pool['vaultA']}.json")
    vault_b_data = load_account_data(f"{cache}/{pool['vaultB']}.json")
    orderbook_data = load_account_data(f"{cache}/{pool['orderbook']}.json")

    with open(f"{cache}/{pool_id}.json") as f:
        cache_meta = json.load(f)
    cache_slot = cache_meta.get("slot", 0)

    if args.debug:
        amounts = []
        if args.input_csv:
            with open(args.input_csv) as f:
                reader = csv.DictReader(f)
                for row in reader:
                    amounts.append(int(row["input_amount"]))
        elif args.input is not None:
            amounts = [args.input]
        else:
            print("ERROR: Provide --input or --input-csv", file=sys.stderr)
            sys.exit(1)

        results = []
        for inp in amounts:
            out, trace = full_quote(
                pool_data,
                oracle_data,
                orderbook_data,
                vault_a_data,
                vault_b_data,
                cache_slot,
                inp,
                args.direction,
                debug=True,
            )
            results.append((inp, out, out / inp if inp > 0 else 0))
            print(
                f"\n--- Debug trace for input={inp} direction={args.direction} ---",
                file=sys.stderr,
            )
            for name, value in trace:
                if isinstance(value, (list, tuple)):
                    print(f"  {name} = {value}", file=sys.stderr)
                elif isinstance(value, bool):
                    print(f"  {name} = {value}", file=sys.stderr)
                elif isinstance(value, int) and abs(value) > 2**32:
                    print(
                        f"  {name} = {value} (0x{value & ((1 << 64) - 1):x})",
                        file=sys.stderr,
                    )
                else:
                    print(f"  {name} = {value}", file=sys.stderr)

        out_f = open(args.output, "w", newline="") if args.output else sys.stdout
        writer = csv.writer(out_f)
        writer.writerow(["input_amount", "output_amount", "price_per_unit"])
        for inp, out, price in results:
            writer.writerow([inp, out, f"{price:.10f}"])
        if args.output:
            out_f.close()
        return

    oracle_price = decode_oracle_price(oracle_data)
    divisor = get_oracle_divisor(oracle_data)
    vault_a = read_vault_amount(vault_a_data)
    vault_b = read_vault_amount(vault_b_data)
    params = read_pool_params(pool_data)
    oracle_age = compute_oracle_age(cache_slot, oracle_data)

    if args.level is not None:
        t3_fee = get_t3_fee(pool_data, args.level)
    else:
        t3_fee = compute_t3_fee(pool_data, oracle_age)

    effective_level = struct.unpack_from("<I", pool_data, 0x0504)[0]
    if effective_level > 0:
        s4_level = compute_s4_level(pool_data, oracle_age)
    else:
        s4_level = 0
    s4_bounds, s4_fees, s4_count = read_s4_table(pool_data)
    s4_offset = table3_interp(s4_bounds, s4_fees, s4_count, s4_level)

    bounds_set1, fees_set1 = read_tier_table(pool_data, 0x2E0)
    bounds_set2, fees_set2 = read_tier_table(pool_data, 0x368)
    base_mult = args.base_mult if args.base_mult is not None else read_oracle_base_mult(oracle_data)
    q2b_offset = read_oracle_q2b_offset(oracle_data)
    b2q_offset = read_oracle_b2q_offset(oracle_data)
    direction_offset = b2q_offset if args.direction == "b2q" else q2b_offset

    if args.base_spread is not None:
        base_spread = args.base_spread
    else:
        base_spread = read_base_spread_from_orderbook(orderbook_data)

    correction, _ = compute_correction(oracle_price, vault_a, vault_b, divisor, params)
    adj_oracle = oracle_price * (10**7 + correction) // 10**7

    amounts = []
    if args.input_csv:
        with open(args.input_csv) as f:
            reader = csv.DictReader(f)
            for row in reader:
                amounts.append(int(row["input_amount"]))
    elif args.input is not None:
        amounts = [args.input]
    else:
        print("ERROR: Provide --input or --input-csv", file=sys.stderr)
        sys.exit(1)

    results = []
    for inp in amounts:
        if args.direction == "b2q":
            out = quote_b2q(
                inp,
                adj_oracle,
                divisor,
                base_spread,
                base_mult,
                t3_fee,
                bounds_set2,
                fees_set2,
                s4_offset,
                direction_offset,
            )
        else:
            out = quote_q2b(
                inp,
                adj_oracle,
                divisor,
                base_spread,
                base_mult,
                t3_fee,
                bounds_set1,
                fees_set1,
                s4_offset,
                direction_offset,
            )
        results.append((inp, out, out / inp if inp > 0 else 0))

    out_f = open(args.output, "w", newline="") if args.output else sys.stdout
    writer = csv.writer(out_f)
    writer.writerow(["input_amount", "output_amount", "price_per_unit"])
    for inp, out, price in results:
        writer.writerow([inp, out, f"{price:.10f}"])
    if args.output:
        out_f.close()


if __name__ == "__main__":
    main()
