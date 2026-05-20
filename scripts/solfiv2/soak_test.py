#!/usr/bin/env python3
"""SolFi V2 soak test using full_quote from quoter.py.

For each iteration:
  1. Refetch all pool accounts from RPC
  2. Simulate B2Q + Q2B via LiteSVM to get ground truth
  3. Run Python quoter (full_quote) against each (input, expected_output)
  4. On first mismatch: snapshot state for regression, stop immediately
  5. On full pass: continue to next iteration

Usage:
    python3 scripts/solfiv2/soak_test.py                    # 10 iterations, all pools
    python3 scripts/solfiv2/soak_test.py -n 30              # 30 iterations
    python3 scripts/solfiv2/soak_test.py --pool 65ZH,Bnwc   # specific pools
    python3 scripts/solfiv2/soak_test.py --no-refetch        # use cached state
    python3 scripts/solfiv2/soak_test.py --replay            # replay saved regression snapshots
"""

import argparse
import base64
import csv
import json
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

from quoter import (
    compute_correction,
    decode_oracle_price,
    decrypt_oracle,
    full_quote,
    get_oracle_divisor,
    load_account_data,
    read_pool_params,
    read_vault_amount,
)

POOL_DIR = Path("pools/solfiv2")
DEFAULT_CACHE_DIR = Path("account_cache")
REGRESSION_DIR = Path("test_fixtures/regressions")
RPC_URL = os.environ.get("RPC_URL", "https://api.mainnet-beta.solana.com")

POOL_FIELDS = [
    (0x008, 8, "discriminator_hi"),
    (0x010, 8, "pool_last_slot"),
    (0x470, 56, "s4_bounds[0..6]"),
    (0x4B0, 56, "s4_fees[0..6]"),
    (0x4F0, 8, "s4_count"),
    (0x4F8, 8, "s4_unk_0x4F8"),
    (0x500, 4, "s4_flag_raw"),
    (0x504, 4, "effective_level"),
    (0x508, 8, "correction_threshold"),
    (0x510, 8, "vault_adj_mult"),
    (0x518, 8, "divisor2"),
    (0x520, 8, "pool_0x520"),
    (0x528, 8, "pool_0x528"),
    (0x530, 8, "max_fee"),
    (0x538, 8, "oracle_thresh"),
    (0x540, 8, "pool_0x540"),
    (0x548, 8, "pool_adj_slot"),
    (0x550, 8, "pool_0x550"),
    (0x558, 8, "pool_0x558"),
    (0x560, 8, "pool_0x560"),
]

ORACLE_FIELDS = [
    (0x00, 8, "oracle_lo"),
    (0x08, 8, "oracle_price_enc"),
    (0x10, 8, "oracle_0x10"),
    (0x18, 8, "oracle_0x18"),
    (0x20, 8, "oracle_0x20"),
    (0x28, 8, "oracle_0x28"),
]

VAULT_FIELDS = [
    (0x40, 8, "amount"),
]

ORDERBOOK_FIELDS = [
    (0x1140, 8, "ob_0x1140"),
    (0x1148, 8, "ob_0x1148"),
]


def snapshot_accounts(
    pool_data, oracle_data, orderbook_data, vault_a_data, vault_b_data, cache_slot
):
    """Capture a snapshot of all account fields for diffing."""
    snap = {"cache_slot": cache_slot}
    for off, sz, name in POOL_FIELDS:
        if off + sz <= len(pool_data):
            snap[f"pool.{name}"] = pool_data[off : off + sz]
    for off, sz, name in ORACLE_FIELDS:
        if off + sz <= len(oracle_data):
            snap[f"oracle.{name}"] = oracle_data[off : off + sz]
    try:
        dec = decrypt_oracle(oracle_data)
        snap["oracle_dec.price"] = struct.pack("<Q", struct.unpack_from("<Q", dec, 0x08)[0])
        snap["oracle_dec.update_slot"] = struct.pack("<Q", struct.unpack_from("<Q", dec, 0x10)[0])
        snap["oracle_dec.base_mult"] = struct.pack("<Q", struct.unpack_from("<Q", dec, 0x18)[0])
        snap["oracle_dec.q2b_offset"] = struct.pack("<Q", struct.unpack_from("<Q", dec, 0x20)[0])
        snap["oracle_dec.b2q_offset"] = struct.pack("<Q", struct.unpack_from("<Q", dec, 0x28)[0])
    except Exception:
        pass
    for off, sz, name in VAULT_FIELDS:
        if off + sz <= len(vault_a_data):
            snap[f"vaultA.{name}"] = vault_a_data[off : off + sz]
        if off + sz <= len(vault_b_data):
            snap[f"vaultB.{name}"] = vault_b_data[off : off + sz]
    for off, sz, name in ORDERBOOK_FIELDS:
        if off + sz <= len(orderbook_data):
            snap[f"ob.{name}"] = orderbook_data[off : off + sz]
    snap["_raw_pool"] = bytes(pool_data)
    snap["_raw_oracle"] = bytes(oracle_data)
    snap["_raw_orderbook"] = bytes(orderbook_data)
    snap["_raw_vaultA"] = bytes(vault_a_data)
    snap["_raw_vaultB"] = bytes(vault_b_data)
    return snap


_ACCOUNT_KNOWN_FIELDS = {
    "_raw_pool": POOL_FIELDS,
    "_raw_oracle": ORACLE_FIELDS,
    "_raw_orderbook": ORDERBOOK_FIELDS,
    "_raw_vaultA": VAULT_FIELDS,
    "_raw_vaultB": VAULT_FIELDS,
}


def _covered_offsets(fields):
    """Return set of byte offsets covered by named fields."""
    covered = set()
    for off, sz, _ in fields:
        for i in range(off, off + sz):
            covered.add(i)
    return covered


def _find_unknown_changed_ranges(old_bytes, new_bytes, known_fields):
    """Find contiguous ranges of changed bytes NOT covered by known fields.

    Returns list of (aligned_start, old_chunk, new_chunk) where start/end
    are extended to 8-byte alignment for better interpretation.
    """
    covered = _covered_offsets(known_fields)
    max_len = min(len(old_bytes), len(new_bytes))

    changed = [i for i in range(max_len) if i not in covered and old_bytes[i] != new_bytes[i]]
    if not changed:
        return []

    ranges = []
    start = end = changed[0]
    for pos in changed[1:]:
        if pos <= end + 4:
            end = pos
        else:
            ranges.append((start, end + 1))
            start = end = pos
    ranges.append((start, end + 1))

    result = []
    for s, e in ranges:
        a_start = s & ~7
        a_end = (e + 7) & ~7
        a_end = min(a_end, max_len)
        result.append((a_start, old_bytes[a_start:a_end], new_bytes[a_start:a_end]))
    return result


def _interpret_chunk(data, rel_off, size):
    """Read little-endian unsigned integer of given size at rel_off."""
    if rel_off + size > len(data):
        return None
    return int.from_bytes(data[rel_off : rel_off + size], "little")


def _interpret_chunk_signed(data, rel_off, size):
    """Read little-endian signed integer of given size at rel_off."""
    if rel_off + size > len(data):
        return None
    return int.from_bytes(data[rel_off : rel_off + size], "little", signed=True)


def print_raw_byte_diffs(prev_snap, curr_snap):
    """Print unknown byte-level changes across all account types."""
    labels = {
        "_raw_pool": "pool",
        "_raw_oracle": "oracle",
        "_raw_orderbook": "orderbook",
        "_raw_vaultA": "vaultA",
        "_raw_vaultB": "vaultB",
    }
    any_printed = False
    for raw_key, label in labels.items():
        old_bytes = prev_snap.get(raw_key, b"")
        new_bytes = curr_snap.get(raw_key, b"")
        if not old_bytes or not new_bytes:
            continue
        known = _ACCOUNT_KNOWN_FIELDS.get(raw_key, [])
        ranges = _find_unknown_changed_ranges(old_bytes, new_bytes, known)
        if not ranges:
            continue
        if not any_printed:
            print("      --- unknown byte changes (not in tracked fields) ---")
            any_printed = True
        for a_start, old_chunk, new_chunk in ranges:
            chunk_len = len(old_chunk)
            print(
                f"      {label} 0x{a_start:04X}..0x{a_start + chunk_len - 1:04X} ({chunk_len} bytes):"
            )
            for rel in range(0, chunk_len, 8):
                abs_off = a_start + rel
                lines = []
                if chunk_len - rel >= 8:
                    o64 = _interpret_chunk(old_chunk, rel, 8)
                    n64 = _interpret_chunk(new_chunk, rel, 8)
                    if o64 != n64:
                        d = n64 - o64
                        lines.append(f"u64: {o64} -> {n64} ({d:+d})")
                        s_old = _interpret_chunk_signed(old_chunk, rel, 8)
                        s_new = _interpret_chunk_signed(new_chunk, rel, 8)
                        if s_old < 0 or s_new < 0:
                            lines.append(f"i64: {s_old} -> {s_new}")
                for sub in (0, 4):
                    if chunk_len - rel - sub >= 4:
                        o32 = _interpret_chunk(old_chunk, rel + sub, 4)
                        n32 = _interpret_chunk(new_chunk, rel + sub, 4)
                        if o32 != n32:
                            lines.append(
                                f"u32@0x{abs_off + sub:04X}: {o32} -> {n32} ({n32 - o32:+d})"
                            )
                for sub in (0, 2, 4, 6):
                    if chunk_len - rel - sub >= 2:
                        o16 = _interpret_chunk(old_chunk, rel + sub, 2)
                        n16 = _interpret_chunk(new_chunk, rel + sub, 2)
                        if o16 != n16:
                            lines.append(
                                f"u16@0x{abs_off + sub:04X}: {o16} -> {n16} ({n16 - o16:+d})"
                            )
                if lines:
                    hex_old = old_chunk[rel : rel + 8].hex()
                    hex_new = new_chunk[rel : rel + 8].hex()
                    print(f"        0x{abs_off:04X}: {hex_old} -> {hex_new}")
                    for line in lines:
                        print(f"          {line}")


def diff_snapshots(prev, curr):
    """Compare two snapshots, return list of (field, old_hex, new_hex, old_int, new_int)."""
    diffs = []
    for key in sorted(set(prev) | set(curr)):
        if key.startswith("_raw_"):
            continue
        if key == "cache_slot":
            if prev.get(key) != curr.get(key):
                diffs.append(
                    (
                        key,
                        str(prev.get(key)),
                        str(curr.get(key)),
                        prev.get(key, 0),
                        curr.get(key, 0),
                    )
                )
            continue
        old = prev.get(key, b"")
        new = curr.get(key, b"")
        if old != new:
            old_hex = old.hex() if old else "(missing)"
            new_hex = new.hex() if new else "(missing)"
            old_int = int.from_bytes(old, "little") if old and len(old) <= 8 else None
            new_int = int.from_bytes(new, "little") if new and len(new) <= 8 else None
            diffs.append((key, old_hex, new_hex, old_int, new_int))
    return diffs


def print_account_diff(pool_name, prev_snap, curr_snap):
    """Print human-readable diff between two account snapshots."""
    diffs = diff_snapshots(prev_snap, curr_snap)
    if not diffs:
        print(f"    [{pool_name}] No account changes detected (known fields)")
    else:
        print(f"    [{pool_name}] Account changes since last PASS ({len(diffs)} tracked fields):")
        for field, old_hex, new_hex, old_int, new_int in diffs:
            if old_int is not None and new_int is not None:
                delta = new_int - old_int
                print(f"      {field:<30s} {old_int:>20d} -> {new_int:>20d}  (delta={delta:+d})")
            else:
                print(f"      {field:<30s} {old_hex} -> {new_hex}")
    print_raw_byte_diffs(prev_snap, curr_snap)


POOLS = [
    {"name": "65ZH", "config": "solfiv2_pool_65ZH.json"},
    {"name": "2kfQ", "config": "solfiv2_pool_2kfQ.json"},
    {"name": "FkEB", "config": "solfiv2_pool_FkEB.json"},
    {"name": "2Q6S", "config": "solfiv2_pool_2Q6S.json"},
    {"name": "BjBH", "config": "solfiv2_pool_BjBH.json"},
]


def run_simulator(
    config_file,
    input_mint,
    num_points,
    output_csv,
    refetch=False,
    min_amount=10_000_000,
    max_amount=100_000_000_000,
    input_csv=None,
    cache_dir=None,
    trace=False,
    retries=2,
):
    """Run the Rust simulator. Returns True on success. Retries on transient RPC errors."""
    cmd = [
        "cargo",
        "run",
        "--release",
        "--bin",
        "simulator",
        "--",
        "--pool",
        str(POOL_DIR / config_file),
        "--input-mint",
        input_mint,
        "--protocol",
        "solfiv2",
        "--output",
        str(output_csv),
    ]
    if cache_dir:
        cmd += ["--cache-dir", str(cache_dir)]
    if input_csv:
        cmd += ["--input-csv", str(input_csv)]
    else:
        cmd += [
            "--min-amount",
            str(min_amount),
            "--max-amount",
            str(max_amount),
            "--num-points",
            str(num_points),
        ]
    if refetch:
        cmd.append("--refetch-rpc")
        cmd += ["--rpc-url", RPC_URL]
    if trace:
        cmd.append("--trace")

    transient_errors = [
        "Block not available",
        "block not available",
        "429 Too Many Requests",
        "503 Service Unavailable",
        "connection reset",
    ]
    for attempt in range(1, retries + 1):
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if result.returncode == 0:
            return True
        err = result.stderr.strip().split("\n")[-1][:200] if result.stderr else "unknown"
        if attempt < retries and any(te in err for te in transient_errors):
            print(f"RPC_RETRY({attempt}) ", end="", flush=True)
            time.sleep(2)
            continue
        print(f"    SIM ERROR: {err[:120]}")
        return False
    return False


def read_sim_csv(path):
    """Read simulator CSV, return list of (input, output) tuples."""
    pairs = []
    with open(path) as f:
        for row in csv.DictReader(f):
            try:
                inp = row.get("input_amount")
                out = row.get("output_amount")
                if inp is None or out is None:
                    continue
                pairs.append((int(inp), int(out)))
            except (ValueError, TypeError):
                continue
    return pairs


def b2q_to_q2b_inputs(b2q_csv, q2b_csv):
    """Create Q2B input CSV from B2Q outputs. Returns count of usable rows."""
    rows = []
    with open(b2q_csv) as f:
        for row in csv.DictReader(f):
            out = int(row["output_amount"])
            if out >= 100_000:
                rows.append({"input_amount": str(out), "output_amount": "0", "price_per_unit": "0"})
    if not rows:
        return 0
    with open(q2b_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["input_amount", "output_amount", "price_per_unit"])
        w.writeheader()
        w.writerows(rows)
    return len(rows)


def load_accounts(cfg, cache_dir):
    """Load raw account data for a pool."""
    cd = cache_dir or DEFAULT_CACHE_DIR
    pool_data = load_account_data(f"{cd}/{cfg['id']}.json")
    oracle_data = load_account_data(f"{cd}/{cfg['oracle']}.json")
    orderbook_data = load_account_data(f"{cd}/{cfg['orderbook']}.json")
    vault_a_data = load_account_data(f"{cd}/{cfg['vaultA']}.json")
    vault_b_data = load_account_data(f"{cd}/{cfg['vaultB']}.json")

    with open(f"{cd}/{cfg['id']}.json") as f:
        cache_slot = json.load(f).get("slot", 0)

    return pool_data, oracle_data, orderbook_data, vault_a_data, vault_b_data, cache_slot


def validate_direction(accounts, cache_slot, direction, sim_pairs, use_jupiter=True):
    """Run full_quote for each pair and compare against simulator ground truth.

    Returns (passed, failed, first_failure) where first_failure is
    (input_amount, expected, got, debug_trace) or None.
    """
    pool_data, oracle_data, orderbook_data, vault_a_data, vault_b_data = accounts
    passed = 0
    failed = 0
    first_failure = None

    import struct

    s4_corr_delta = struct.unpack_from("<I", pool_data, 0x0510)[0]
    oracle_thresh = struct.unpack_from("<Q", pool_data, 0x0538)[0]
    s4_boundary = s4_corr_delta * 10 == oracle_thresh

    for inp, expected in sim_pairs:
        if expected == 0:
            continue
        try:
            got, _ = full_quote(
                pool_data,
                oracle_data,
                orderbook_data,
                vault_a_data,
                vault_b_data,
                cache_slot,
                inp,
                direction,
                debug=False,
            )
        except Exception:
            got = -1

        if abs(got - expected) <= 1:
            passed += 1
        elif s4_boundary and expected > 0 and abs(got - expected) / expected <= 0.001:
            passed += 1
        else:
            failed += 1
            _, dt = full_quote(
                pool_data,
                oracle_data,
                orderbook_data,
                vault_a_data,
                vault_b_data,
                cache_slot,
                inp,
                direction,
                debug=True,
            )
            first_failure = (inp, expected, got, dt)
            return passed, failed, first_failure

    return passed, failed, first_failure


def print_state_summary(accounts, cache_slot):
    """Print key state info for diagnostics."""
    pool_data, oracle_data, _, vault_a_data, vault_b_data = accounts
    oracle_price = decode_oracle_price(oracle_data)
    divisor = get_oracle_divisor(oracle_data)
    vault_a = read_vault_amount(vault_a_data)
    vault_b = read_vault_amount(vault_b_data)
    params = read_pool_params(pool_data)
    correction, _ = compute_correction(oracle_price, vault_a, vault_b, divisor, params)
    pool_last = struct.unpack_from("<Q", pool_data, 0x010)[0]
    eff_slot = max(cache_slot, pool_last)
    dec = decrypt_oracle(oracle_data)
    oracle_upd = struct.unpack_from("<Q", dec, 0x10)[0]
    oa = max(0, eff_slot - oracle_upd)
    eff_level = struct.unpack_from("<I", pool_data, 0x0504)[0]
    flag = struct.unpack_from("<I", pool_data, 0x500)[0]
    ct = struct.unpack_from("<Q", pool_data, 0x508)[0]
    cn = abs(correction) <= ct
    ot = struct.unpack_from("<Q", pool_data, 0x538)[0]
    pa = struct.unpack_from("<Q", pool_data, 0x548)[0]
    pool_age = eff_slot - pool_last
    return (
        f"oa={oa} eff={eff_level} flag={flag} corr={correction} ct={ct} "
        f"cn={cn} pl={pool_last} ou={oracle_upd} ot={ot} pa={pa} "
        f"cs={cache_slot} page={pool_age}"
    )


def run_trace_comparison(pool_entry, cfg, direction, inp, expected, cache_dir):
    """Generate trace and run compare_traces.py for a failing case."""
    mint = cfg["mintA"] if direction == "b2q" else cfg["mintB"]

    trace_dir = Path("traces")
    dir_tag = direction

    print(f"\n    Generating trace for input={inp} direction={direction}...")
    tmp_csv = Path(f"/tmp/soak_trace_{direction}.csv")

    ok = run_simulator(
        pool_entry["config"],
        mint,
        1,
        tmp_csv,
        refetch=False,
        min_amount=inp,
        max_amount=inp,
        cache_dir=cache_dir,
        trace=True,
    )
    if not ok:
        print("    Failed to generate trace")
        return

    pairs = read_sim_csv(tmp_csv)
    if not pairs:
        print("    No output from trace run")
        return
    trace_expected = pairs[0][1]

    import glob

    pattern = str(trace_dir / f"trace_SV2EYYJy_cpi2_{dir_tag}_amt{inp}.json")
    matches = glob.glob(pattern)
    if not matches:
        print(f"    Trace file not found: {pattern}")
        return
    trace_file = matches[0]

    print("    Running compare_traces.py...")
    print(f"    Trace output={trace_expected} (sim expected={expected})")

    config_path = str(POOL_DIR / pool_entry["config"])
    cd = str(cache_dir) if cache_dir else "account_cache"
    cmd = [
        sys.executable,
        "scripts/solfiv2/compare_traces.py",
        trace_file,
        str(trace_expected),
        "--config",
        config_path,
        "--input",
        str(inp),
        "--direction",
        direction,
        "--cache-dir",
        cd,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    print(result.stdout)
    if result.stderr:
        lines = result.stderr.strip().split("\n")
        for line in lines[-5:]:
            print(f"    {line}")


def _handle_failure(
    direction,
    pool_entry,
    cfg,
    name,
    first_fail,
    prev_snapshots,
    curr_snap,
    pool_data,
    oracle_data,
    orderbook_data,
    vault_a_data,
    vault_b_data,
    cache_slot,
    state_info,
    cache_dir,
    no_stop=False,
):
    """Print failure diagnostics and save regression snapshot. Returns True if should stop."""
    inp, expected, got, dt = first_fail
    diff = got - expected
    pct = f"({diff / expected:+.6%})" if expected else ""
    print(f"    FIRST FAIL: input={inp} expected={expected} got={got} diff={diff:+d} {pct}")

    if prev_snapshots and name in prev_snapshots:
        print_account_diff(name, prev_snapshots[name], curr_snap)

    key_vars = [
        "oracle_price",
        "adj_oracle",
        "correction",
        "correction_negligible",
        "oracle_age",
        "effective_level",
        "s4_flag_raw",
        "pool_ahead",
        "all_slots_match",
        "use_oracle",
        "raw",
        "fee",
        "output",
        "pool_adj_slot",
        "b2q_skip",
        "q2b_skip",
        "b2q_s4",
        "q2b_s4",
        "spread_zeroed",
        "eff_base_spread",
        "correction_exceeds",
        "pool_behind",
        "imbalance",
        "oracle_thresh",
        "correction_mag",
        "pool_oracle_gap",
        "correction_exceeds_strict",
    ]
    for vname, vval in dt:
        if vname in key_vars:
            print(f"    {vname} = {vval}")

    save_regression_snapshot(
        name,
        direction,
        inp,
        expected,
        pool_data,
        oracle_data,
        orderbook_data,
        vault_a_data,
        vault_b_data,
        cache_slot,
        state_info,
        debug_trace=dt,
    )

    if not no_stop:
        run_trace_comparison(pool_entry, cfg, direction, inp, expected, cache_dir)

    return not no_stop


def run_iteration(
    pools,
    num_points,
    min_amount,
    max_amount,
    refetch,
    cache_dir,
    prev_snapshots=None,
    no_stop=False,
    use_jupiter=True,
):
    """Run one full iteration across all pools. Returns (passed, failed, stop, snapshots)."""
    total_passed = 0
    total_failed = 0
    any_failure = False
    snapshots = {}

    tmp_b2q = Path("/tmp/soak_v2_b2q.csv")
    tmp_q2b = Path("/tmp/soak_v2_q2b.csv")
    tmp_q2b_input = Path("/tmp/soak_v2_q2b_input.csv")

    for pool_entry in pools:
        name = pool_entry["name"]
        cfg = load_pool_config(pool_entry["config"])

        print(f"  {name} b2q ", end="", flush=True)
        ok = run_simulator(
            pool_entry["config"],
            cfg["mintA"],
            num_points,
            tmp_b2q,
            refetch=refetch,
            min_amount=min_amount,
            max_amount=max_amount,
            cache_dir=cache_dir,
        )
        if not ok:
            print("SIM_FAIL")
            total_failed += 1
            any_failure = True
            if not no_stop:
                return total_passed, total_failed, True, snapshots
            continue

        try:
            pool_data, oracle_data, orderbook_data, vault_a_data, vault_b_data, cache_slot = (
                load_accounts(cfg, cache_dir)
            )
            accounts = (pool_data, oracle_data, orderbook_data, vault_a_data, vault_b_data)
        except Exception as e:
            print(f"LOAD_FAIL: {e}")
            total_failed += 1
            any_failure = True
            if not no_stop:
                return total_passed, total_failed, True, snapshots
            continue

        curr_snap = snapshot_accounts(
            pool_data, oracle_data, orderbook_data, vault_a_data, vault_b_data, cache_slot
        )

        b2q_pairs = read_sim_csv(tmp_b2q)
        passed, failed, first_fail = validate_direction(accounts, cache_slot, "b2q", b2q_pairs)
        total_passed += passed
        total_failed += failed

        state_info = print_state_summary(accounts, cache_slot)
        status = "OK" if failed == 0 else "FAIL"
        print(f"{passed}/{passed + failed} {status} ({state_info})")

        if failed > 0:
            any_failure = True
            should_stop = _handle_failure(
                "b2q",
                pool_entry,
                cfg,
                name,
                first_fail,
                prev_snapshots,
                curr_snap,
                pool_data,
                oracle_data,
                orderbook_data,
                vault_a_data,
                vault_b_data,
                cache_slot,
                state_info,
                cache_dir,
                no_stop=no_stop,
            )
            if should_stop:
                return total_passed, total_failed, True, snapshots
            continue

        usable = b2q_to_q2b_inputs(tmp_b2q, tmp_q2b_input)
        if usable == 0:
            print(f"  {name} q2b skip (no B2Q outputs)")
            snapshots[name] = curr_snap
            continue

        print(f"  {name} q2b ", end="", flush=True)
        ok = run_simulator(
            pool_entry["config"],
            cfg["mintB"],
            0,
            tmp_q2b,
            refetch=False,
            input_csv=tmp_q2b_input,
            cache_dir=cache_dir,
        )
        if not ok:
            print("SIM_FAIL")
            total_failed += 1
            any_failure = True
            if not no_stop:
                return total_passed, total_failed, True, snapshots
            continue

        q2b_pairs = read_sim_csv(tmp_q2b)
        passed, failed, first_fail = validate_direction(accounts, cache_slot, "q2b", q2b_pairs)
        total_passed += passed
        total_failed += failed

        status = "OK" if failed == 0 else "FAIL"
        print(f"{passed}/{passed + failed} {status} ({state_info})")

        if failed > 0:
            any_failure = True
            should_stop = _handle_failure(
                "q2b",
                pool_entry,
                cfg,
                name,
                first_fail,
                prev_snapshots,
                curr_snap,
                pool_data,
                oracle_data,
                orderbook_data,
                vault_a_data,
                vault_b_data,
                cache_slot,
                state_info,
                cache_dir,
                no_stop=no_stop,
            )
            if should_stop:
                return total_passed, total_failed, True, snapshots
            continue

        snapshots[name] = curr_snap

    return total_passed, total_failed, any_failure and not no_stop, snapshots


def save_regression_snapshot(
    pool_name,
    direction,
    input_amount,
    expected,
    pool_data,
    oracle_data,
    orderbook_data,
    vault_a_data,
    vault_b_data,
    cache_slot,
    state_info,
    debug_trace=None,
):
    """Save a failing test case as a regression snapshot."""
    REGRESSION_DIR.mkdir(parents=True, exist_ok=True)
    snap = {
        "pool_name": pool_name,
        "direction": direction,
        "input_amount": input_amount,
        "expected_output": expected,
        "cache_slot": cache_slot,
        "state_info": state_info,
        "pool_data": base64.b64encode(pool_data).decode(),
        "oracle_data": base64.b64encode(oracle_data).decode(),
        "orderbook_data": base64.b64encode(orderbook_data).decode(),
        "vault_a_data": base64.b64encode(vault_a_data).decode(),
        "vault_b_data": base64.b64encode(vault_b_data).decode(),
    }
    if debug_trace:
        snap["debug_trace"] = {
            name: val if isinstance(val, (int, float, bool, str)) else str(val)
            for name, val in debug_trace
        }
    fname = f"{pool_name}_{direction}_{input_amount}.json"
    path = REGRESSION_DIR / fname
    with open(path, "w") as f:
        json.dump(snap, f, indent=2)
    print(f"    Saved regression snapshot: {path}")
    return path


def replay_regressions(verbose=False):
    """Replay all saved regression snapshots. Returns (passed, failed)."""
    if not REGRESSION_DIR.exists():
        print("No regression directory found.")
        return 0, 0

    files = sorted(REGRESSION_DIR.glob("*.json"))
    if not files:
        print("No regression snapshots found.")
        return 0, 0

    print(f"Replaying {len(files)} regression snapshots...")
    passed = 0
    failed = 0
    for path in files:
        with open(path) as f:
            snap = json.load(f)
        pool_data = base64.b64decode(snap["pool_data"])
        oracle_data = base64.b64decode(snap["oracle_data"])
        orderbook_data = base64.b64decode(snap["orderbook_data"])
        vault_a_data = base64.b64decode(snap["vault_a_data"])
        vault_b_data = base64.b64decode(snap["vault_b_data"])
        cache_slot = snap["cache_slot"]
        inp = snap["input_amount"]
        expected = snap["expected_output"]
        direction = snap["direction"]
        name = snap["pool_name"]

        try:
            got, dt = full_quote(
                pool_data,
                oracle_data,
                orderbook_data,
                vault_a_data,
                vault_b_data,
                cache_slot,
                inp,
                direction,
                debug=True,
            )
        except Exception:
            got = -1
            dt = []

        s4_cd = struct.unpack_from("<I", pool_data, 0x0510)[0]
        s4_ot = struct.unpack_from("<Q", pool_data, 0x0538)[0]
        s4_bnd = s4_cd * 10 == s4_ot

        ok = abs(got - expected) <= 1
        if not ok and s4_bnd and expected > 0 and abs(got - expected) / expected <= 0.001:
            ok = True
        if ok:
            passed += 1
            if verbose:
                print(f"  PASS {name} {direction} input={inp}")
        else:
            failed += 1
            diff = got - expected
            pct = f"({diff / expected:+.6%})" if expected else ""
            print(
                f"  FAIL {name} {direction} input={inp} expected={expected} got={got} diff={diff:+d} {pct}"
            )
            print(f"    state: {snap.get('state_info', 'N/A')}")
            if dt:
                print("    --- current debug trace ---")
                for vname, vval in dt:
                    print(f"    {vname} = {vval}")
            saved_dt = snap.get("debug_trace")
            if saved_dt:
                current_dt = {n: v for n, v in dt} if dt else {}
                diffs = []
                for k, saved_v in saved_dt.items():
                    curr_v = current_dt.get(k)
                    if curr_v is not None and str(curr_v) != str(saved_v):
                        diffs.append((k, saved_v, curr_v))
                if diffs:
                    print("    --- changed since snapshot ---")
                    for k, old, new in diffs:
                        print(f"    {k}: {old} -> {new}")

    if failed == 0:
        print(f"  All {passed} regressions PASS")
    else:
        print(f"  {passed} passed, {failed} FAILED")
    return passed, failed


def load_pool_config(config_file):
    with open(POOL_DIR / config_file) as f:
        return json.load(f)


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("-n", "--iterations", type=int, default=10)
    ap.add_argument("--pool", type=str, help="Filter pools (comma-sep, substring)")
    ap.add_argument("--points", type=int, default=100, help="Test points per direction")
    ap.add_argument("--min-amount", type=int, default=10_000_000)
    ap.add_argument("--max-amount", type=int, default=100_000_000_000)
    ap.add_argument("--no-refetch", action="store_true")
    ap.add_argument("--cache-dir", type=str, default=None)
    ap.add_argument(
        "--replay",
        action="store_true",
        help="Replay saved regression snapshots instead of running soak test",
    )
    ap.add_argument(
        "--no-stop", action="store_true", help="Continue after failures (still saves regressions)"
    )
    ap.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Verbose output (show debug trace on replay failures)",
    )
    args = ap.parse_args()

    if args.replay:
        passed, failed = replay_regressions(verbose=args.verbose)
        sys.exit(1 if failed > 0 else 0)

    cache_dir = Path(args.cache_dir) if args.cache_dir else None
    refetch = not args.no_refetch

    pools = POOLS
    if args.pool:
        filters = [f.strip().lower() for f in args.pool.split(",")]
        pools = [p for p in pools if any(f in p["name"].lower() for f in filters)]

    if not pools:
        print("No pools matched filter")
        sys.exit(1)

    pool_names = ", ".join(p["name"] for p in pools)
    mode = "refetch" if refetch else "cached"
    stop_mode = "no-stop" if args.no_stop else "fail-fast"
    print(
        f"SolFi V2 soak test v2: {args.iterations} iterations, "
        f"{len(pools)} pools ({pool_names}), {args.points} points, mode={mode}, {stop_mode}"
    )
    print()

    total_passed = 0
    total_failed = 0
    prev_snapshots = None

    for i in range(1, args.iterations + 1):
        print(f"--- Iteration {i}/{args.iterations} ---")
        t0 = time.time()

        passed, failed, stop, snapshots = run_iteration(
            pools,
            args.points,
            args.min_amount,
            args.max_amount,
            refetch=refetch,
            cache_dir=cache_dir,
            prev_snapshots=prev_snapshots,
            no_stop=args.no_stop,
        )

        elapsed = time.time() - t0
        print(f"  -> {passed} passed, {failed} failed ({elapsed:.1f}s)")

        total_passed += passed
        total_failed += failed

        if stop:
            print(f"\nABORT: failures in iteration {i}")
            sys.exit(1)

        prev_snapshots = snapshots
        print()

    if total_failed > 0:
        print(
            f"DONE with failures: {total_passed} passed, {total_failed} FAILED "
            f"across {args.iterations} iterations"
        )
        sys.exit(1)

    print(f"ALL PASSED: {total_passed} total across {args.iterations} iterations")


if __name__ == "__main__":
    main()
