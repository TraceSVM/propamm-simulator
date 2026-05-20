"""GoonFi V2 quoter — reverse-engineered from sBPF execution traces.

Two formula modes gated by vs == vs_pw (market[0x670] == market[0x688]):
  vsEQ: piecewise vault correction (0x678/0x688), direct spread values
  vsNE: simple vault correction (0x670), spread * spread_param / 1M

Path selection:
  B2Q: sA==0 → position integral | sB==0 → input-weighted | STALE → input-weighted
  Q2B: sB==0 → position integral | STALE adj_pos>0 → position integral | decay → simple
"""

import base64
import csv
import json
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

SCALE = 1_000_000
U64_MAX = (1 << 64) - 1


def u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


@dataclass
class GoonFiMarketParams:
    mint_a_decimals: int = 0
    mint_b_decimals: int = 0
    position_b2q: int = 0
    position_q2b: int = 0
    slot_a: int = 0
    slot_b: int = 0
    fee_multiplier: int = 0
    fee_base: int = 0
    spread_b2q: list = field(default_factory=list)
    spread_q2b: list = field(default_factory=list)
    cum_boundaries_b2q: list = field(default_factory=list)
    cum_boundaries_q2b: list = field(default_factory=list)
    vault_threshold: int = 0
    vault_scale: int = 0
    stale_vault_threshold: int = 0
    vault_scale_high: int = 0
    vault_scale_pw: int = 0
    vault_reference: int = 0
    jup_per_tier_fees: list = field(default_factory=list)
    raw_data: bytes = b""


@dataclass
class GoonFiOracleParams:
    bid_price: int = 0
    ask_price: int = 0
    oracle_slot: int = 0
    spread_param: int = 0


def decode_market_params(data: bytes, use_jupiter: bool = True) -> GoonFiMarketParams:
    if len(data) < 0x800:
        raise ValueError(f"Market account too small: {len(data)} bytes")
    regime_byte = data[0x69D] if use_jupiter else data[0x69F]
    regime = min(regime_byte, 6)
    base = 0xF0 + regime * 0xB0
    return GoonFiMarketParams(
        mint_a_decimals=data[0x7BC],
        mint_b_decimals=data[0x7BD],
        position_b2q=u64(data, 0x10),
        position_q2b=u64(data, 0x18),
        slot_a=u64(data, 0x20),
        slot_b=u64(data, 0x28),
        fee_multiplier=data[0x699],
        fee_base=u64(data, base + 0xA0),
        spread_b2q=[u64(data, base + i * 8) for i in range(10)],
        spread_q2b=[u64(data, base + 0x50 + i * 8) for i in range(10)],
        jup_per_tier_fees=[],
        cum_boundaries_b2q=[u64(data, 0x5C0 + i * 8) for i in range(10)],
        cum_boundaries_q2b=[u64(data, 0x610 + i * 8) for i in range(10)],
        vault_threshold=u64(data, 0x660),
        vault_scale=u64(data, 0x670),
        stale_vault_threshold=u64(data, 0x678),
        vault_scale_high=u64(data, 0x680),
        vault_scale_pw=u64(data, 0x688),
        vault_reference=u64(data, 0x690),
        raw_data=data,
    )


def decode_oracle_params(data: bytes) -> GoonFiOracleParams:
    if len(data) < 24:
        raise ValueError(f"Oracle account too small: {len(data)} bytes")
    return GoonFiOracleParams(
        bid_price=u64(data, 0),
        ask_price=u64(data, 8),
        oracle_slot=u32(data, 0x10),
        spread_param=u32(data, 0x14),
    )


def get_vault_balance(data: bytes) -> int:
    return u64(data, 0x40)


def _simple_vault_corr(abs_delta: int, signed_delta: int, divisor: int) -> int:
    """Simple vault correction: (1M * |delta| + div/2) // div, signed."""
    if divisor <= 0:
        return 0
    corr = (SCALE * abs_delta + divisor // 2) // divisor
    return -corr if signed_delta < 0 else corr


def _stale_vault_corr(abs_delta: int, signed_delta: int, mp, is_q2b: bool) -> tuple[int, int]:
    """Piecewise vault correction using 0x678/0x688. Returns (signed_corr, excess).

    Verified from sBPF trace analysis:
      base = (SCALE * threshold + vs // 2) // vs   (uses vs at 0x670)
      excess divisor depends on sign of signed_delta (vault below/above ref):
        signed_d >= 0: B2Q → vs_pw (0x688),       Q2B → vsh (0x680, = vs_pw >> 1)
        signed_d <  0: B2Q → vsh,                 Q2B → vs_pw
    """
    threshold = mp.stale_vault_threshold
    vs = mp.vault_scale
    vs_pw = mp.vault_scale_pw
    vsh = mp.vault_scale_high
    if vs == 0:
        return 0, 0
    if abs_delta <= threshold:
        corr = (abs_delta * SCALE + vs // 2) // vs
        total = -corr if signed_delta < 0 else corr
        return total, 0
    base = (threshold * SCALE + vs // 2) // vs
    excess_d = abs_delta - threshold
    if signed_delta >= 0:
        div = vsh if is_q2b else vs_pw
    else:
        div = vs_pw if is_q2b else vsh
    excess = (excess_d * SCALE + div // 2) // div if div > 0 else 0
    total = base + excess
    total = -total if signed_delta < 0 else total
    return total, excess


def _adj_price(base_price: int, correction: int) -> int:
    return base_price * (SCALE + correction) // SCALE


def _tier_price_fn(
    adj: int,
    spread_table: list,
    eff_fee: int,
    spread_param: int,
    is_b2q: bool,
    per_tier_fees: list | None = None,
    tier_offset: int = 0,
):
    """Return a tier_price(tier_idx) → int function.

    When per_tier_fees is provided (Jupiter inverted-table pools), each tier
    uses its own fee value directly instead of spread + eff_fee.
    tier_offset adjusts the per_tier_fees index (typically bstart, since
    _input_weighted_output passes 1-based tier indices when bounds[0]==0).
    """

    def tp(tier_idx: int) -> int:
        if per_tier_fees:
            fee_idx = max(0, tier_idx - tier_offset)
            fee = per_tier_fees[min(fee_idx, len(per_tier_fees) - 1)]
        else:
            fee = spread_table[tier_idx] + eff_fee
        sa = fee * spread_param // SCALE
        if is_b2q:
            return adj * (SCALE - sa) // SCALE
        return adj * (SCALE + sa) // SCALE

    return tp


def _interp_price_at_pos(pos: int, tp, boundaries: list, is_b2q: bool, start: int = 0) -> int:
    """Interpolated tier price at a position. Floor for B2Q, ceiling for Q2B."""
    if pos <= boundaries[start]:
        return tp(start)
    for k in range(start, len(boundaries) - 1):
        if pos <= boundaries[k + 1]:
            tw = boundaries[k + 1] - boundaries[k]
            dist = pos - boundaries[k]
            rem = tw - dist
            num = dist * tp(k + 1) + rem * tp(k)
            if is_b2q:
                return num // tw
            return (num + tw - 1) // tw
    return tp(len(boundaries) - 1)


def _pos_integral(old_pos: int, new_pos: int, price_fn, price_scale: int, is_b2q: bool) -> int:
    """Position integral: output = f(new) - f(old)."""
    if is_b2q:
        return (
            new_pos * price_fn(new_pos) // price_scale - old_pos * price_fn(old_pos) // price_scale
        )
    return price_scale * new_pos // price_fn(new_pos) - price_scale * old_pos // price_fn(old_pos)


def _input_weighted_output(
    input_amount: int,
    tp,
    boundaries: list,
    price_scale: int,
    is_b2q: bool,
    start: int = 0,
) -> int:
    """Input-based tier interpolation: weighted price from consumed/unused."""
    if input_amount <= boundaries[start]:
        if is_b2q:
            return input_amount * tp(start) // price_scale
        return price_scale * input_amount // tp(start)
    for i in range(start, len(boundaries) - 1):
        if input_amount <= boundaries[i + 1]:
            tw = boundaries[i + 1] - boundaries[i]
            consumed = input_amount - boundaries[i]
            unused = tw - consumed
            if is_b2q:
                num = consumed * tp(i + 1) + unused * tp(i)
                return input_amount * (num // tw) // price_scale
            num = consumed * tp(i + 1) + unused * tp(i)
            return price_scale * input_amount // ((num + tw - 1) // tw)
    last = tp(len(boundaries) - 1)
    if is_b2q:
        return input_amount * last // price_scale
    return price_scale * input_amount // last


def _staleness(clock_slot: int, slot: int) -> int:
    """Compute staleness, clamping RPC race (negative) to 999."""
    if clock_slot <= 0:
        return 999
    raw = clock_slot - slot
    return raw if raw >= 0 else 999


def _oracle_adj_stale(clock_slot: int, oracle_slot: int, fee_mult: int, sa_is_zero: bool) -> int:
    """Compute oracle-based adj_stale for fee scaling."""
    raw = clock_slot - oracle_slot - fee_mult
    if sa_is_zero:
        return max(1, raw)
    if clock_slot == oracle_slot:
        return max(1, raw)
    return max(0, raw)


def get_quote(
    market_params: GoonFiMarketParams,
    oracle_params: GoonFiOracleParams,
    input_amount: int,
    is_a_to_b: bool,
    vault_a_balance: int = 0,
    clock_slot: int = 0,
    debug: bool = False,
) -> int:
    if input_amount == 0:
        return 0

    mp = market_params
    op = oracle_params
    base_price = op.bid_price if is_a_to_b else op.ask_price
    sp = op.spread_param
    spread = mp.spread_b2q if is_a_to_b else mp.spread_q2b
    bounds = mp.cum_boundaries_b2q if is_a_to_b else mp.cum_boundaries_q2b
    ps = 10**mp.mint_a_decimals
    vs, vs_pw = mp.vault_scale, mp.vault_scale_pw
    fb = mp.fee_base
    eq = vs == vs_pw

    _jup_pt = mp.jup_per_tier_fees
    if _jup_pt:
        spread = [0] * len(spread)

    signed_d = mp.vault_reference - vault_a_balance if (vs > 0 and vault_a_balance > 0) else 0
    abs_d = abs(signed_d)
    sa = _staleness(clock_slot, mp.slot_a)
    sb = _staleness(clock_slot, mp.slot_b)
    bstart = 1 if bounds[0] == 0 else 0

    if is_a_to_b:
        if sa == 0:
            if eq:
                corr = _simple_vault_corr(abs_d, signed_d, vs_pw)
            else:
                corr, _ = _stale_vault_corr(abs_d, signed_d, mp, is_q2b=False)
            adj = _adj_price(base_price, corr)
            old_p, new_p = mp.position_b2q, mp.position_b2q + input_amount

            if not eq and spread[0] == 0 and new_p <= bounds[bstart]:
                raw_adj = clock_slot - op.oracle_slot - mp.fee_multiplier
                stale_fee = 1 + fb * max(1, raw_adj)
                eff_price = adj * (SCALE - stale_fee) // SCALE
                term_new = new_p * eff_price // ps
                term_old = old_p * eff_price // ps
                output = term_new - term_old
            else:
                adj_st = _oracle_adj_stale(clock_slot, op.oracle_slot, mp.fee_multiplier, True)
                eff_fee = fb * adj_st
                tp = _tier_price_fn(
                    adj, spread, eff_fee, sp, is_b2q=True, per_tier_fees=_jup_pt, tier_offset=bstart
                )
                pfn = lambda pos: _interp_price_at_pos(pos, tp, bounds, True, bstart)
                output = _pos_integral(old_p, new_p, pfn, ps, is_b2q=True)

        elif sb == 0:
            corr, _ = _stale_vault_corr(abs_d, signed_d, mp, is_q2b=False)
            adj = _adj_price(base_price, corr)
            adj_pos = mp.position_b2q - mp.vault_threshold * sa
            if adj_pos > 0:
                tp = _tier_price_fn(
                    adj, spread, fb, sp, is_b2q=True, per_tier_fees=_jup_pt, tier_offset=bstart
                )
                pfn = lambda pos: _interp_price_at_pos(pos, tp, bounds, True)
                output = _pos_integral(adj_pos, adj_pos + input_amount, pfn, ps, is_b2q=True)
            else:
                tp = _tier_price_fn(
                    adj, spread, fb, sp, is_b2q=True, per_tier_fees=_jup_pt, tier_offset=bstart
                )
                output = _input_weighted_output(input_amount, tp, bounds, ps, is_b2q=True)

        else:
            if eq:
                corr, _ = _stale_vault_corr(abs_d, signed_d, mp, is_q2b=False)
                adj = _adj_price(base_price, corr)
                tier = next(
                    (i for i in range(len(bounds)) if input_amount <= bounds[i]),
                    len(bounds),
                )
                tier = min(tier, len(spread) - 1)
                adj_st = _oracle_adj_stale(clock_slot, op.oracle_slot, mp.fee_multiplier, sa == 0)
                if _jup_pt:
                    spread_sub = _jup_pt[min(tier, len(_jup_pt) - 1)]
                else:
                    spread_sub = spread[tier] + fb * adj_st
                output = input_amount * (adj * (SCALE - spread_sub) // SCALE) // ps
            else:
                corr, _ = _stale_vault_corr(abs_d, signed_d, mp, is_q2b=False)
                adj = _adj_price(base_price, corr)
                adj_st = _oracle_adj_stale(clock_slot, op.oracle_slot, mp.fee_multiplier, sa == 0)
                tp = _tier_price_fn(
                    adj,
                    spread,
                    fb if _jup_pt else fb * adj_st,
                    sp,
                    is_b2q=True,
                    per_tier_fees=_jup_pt,
                    tier_offset=bstart,
                )
                output = _input_weighted_output(
                    input_amount, tp, bounds, ps, is_b2q=True, start=bstart
                )

    else:
        if sb == 0:
            corr, _ = _stale_vault_corr(abs_d, signed_d, mp, is_q2b=True)
            adj = _adj_price(base_price, corr)
            tp = _tier_price_fn(
                adj, spread, fb, sp, is_b2q=False, per_tier_fees=_jup_pt, tier_offset=bstart
            )
            old_p, new_p = mp.position_q2b, mp.position_q2b + input_amount
            pfn = lambda pos: _interp_price_at_pos(pos, tp, bounds, False)
            output = _pos_integral(old_p, new_p, pfn, ps, is_b2q=False)

        else:
            adj_pos = mp.position_q2b - mp.vault_threshold * sb

            if adj_pos > 0:
                corr, _ = _stale_vault_corr(abs_d, signed_d, mp, is_q2b=True)
                adj = _adj_price(base_price, corr)
                adj_st = _oracle_adj_stale(clock_slot, op.oracle_slot, mp.fee_multiplier, sa == 0)
                eff_fee = fb * adj_st
                tp = _tier_price_fn(
                    adj,
                    spread,
                    eff_fee,
                    sp,
                    is_b2q=False,
                    per_tier_fees=_jup_pt,
                    tier_offset=bstart,
                )
                pfn = lambda pos: _interp_price_at_pos(pos, tp, bounds, False)
                output = _pos_integral(adj_pos, adj_pos + input_amount, pfn, ps, is_b2q=False)

            else:
                if eq:
                    corr, _ = _stale_vault_corr(abs_d, signed_d, mp, is_q2b=True)
                    adj = _adj_price(base_price, corr)
                    tier = next(
                        (i for i in range(len(bounds)) if input_amount <= bounds[i]),
                        len(bounds),
                    )
                    tier = min(tier, len(spread) - 1)
                    fee = spread[tier] + (fb if sa == 0 else 0)
                    output = ps * input_amount // (adj * (SCALE + fee) // SCALE)
                else:
                    corr, _ = _stale_vault_corr(abs_d, signed_d, mp, is_q2b=True)
                    adj = _adj_price(base_price, corr)
                    adj_st = _oracle_adj_stale(
                        clock_slot, op.oracle_slot, mp.fee_multiplier, sa == 0
                    )
                    tp = _tier_price_fn(
                        adj,
                        spread,
                        fb if _jup_pt else fb * adj_st,
                        sp,
                        is_b2q=False,
                        per_tier_fees=_jup_pt,
                        tier_offset=bstart,
                    )
                    output = _input_weighted_output(input_amount, tp, bounds, ps, is_b2q=False)

    if debug:
        print(f"  output={output}")
    return max(output, 0)


def load_account_from_cache(cache_dir: Path | str, pubkey: str) -> bytes:
    cache_file = Path(cache_dir) / f"{pubkey}.json"
    with open(cache_file) as f:
        return base64.b64decode(json.load(f)["data"])


def load_pool_from_config(config_path: str | Path) -> dict:
    with open(config_path) as f:
        return json.load(f)


def main():
    import argparse

    parser = argparse.ArgumentParser(description="GoonFi V2 quoter")
    parser.add_argument("--config", required=True)
    parser.add_argument("--input", type=int)
    parser.add_argument("--direction", choices=["a2b", "b2a"], required=True)
    parser.add_argument("--cache-dir", default="account_cache")
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--test-csv", help="CSV to verify against")
    parser.add_argument(
        "--jupiter", action="store_true", help="Use Jupiter fee/spread tables (+0x210)"
    )
    args = parser.parse_args()

    cfg = load_pool_from_config(args.config)
    cache = Path(args.cache_dir)
    mp = decode_market_params(load_account_from_cache(cache, cfg["id"]), use_jupiter=args.jupiter)
    op = decode_oracle_params(load_account_from_cache(cache, cfg["eventAuthority"]))
    va_bal = get_vault_balance(load_account_from_cache(cache, cfg["vaultA"]))
    is_a2b = args.direction == "a2b"

    if args.test_csv:
        passed = failed = 0
        with open(args.test_csv) as f:
            for row in csv.DictReader(f):
                inp = int(row["input_amount"])
                exp = int(row["output_amount"])
                if exp == 0:
                    continue
                got = get_quote(mp, op, inp, is_a2b, va_bal)
                if got == exp:
                    passed += 1
                else:
                    failed += 1
                    print(f"MISMATCH: in={inp} exp={exp} got={got} diff={got - exp:+d}")
                    if failed >= 10:
                        break
        print(f"{'PASS' if failed == 0 else 'FAIL'} {passed}/{passed + failed}")
        sys.exit(1 if failed else 0)
    elif args.input is not None:
        out = get_quote(mp, op, args.input, is_a2b, va_bal, debug=args.debug)
        print(f"Output: {out}")


if __name__ == "__main__":
    main()
