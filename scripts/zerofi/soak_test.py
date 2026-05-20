#!/usr/bin/env python3
"""Soak test for ZeroFi quoter: refetch + simulate + validate in a loop.

Each iteration:
  1. For each pool: refetch accounts via simulator (B2Q + Q2B)
  2. Run the Python quoter against every test point
  3. On first mismatch: save regression snapshot, abort (or continue with --no-stop)

Usage:
    python3 scripts/zerofi/soak_test.py                 # 10 iterations, all pools
    python3 scripts/zerofi/soak_test.py -n 50           # 50 iterations
    python3 scripts/zerofi/soak_test.py --pool usdt_usdc # single pool
    python3 scripts/zerofi/soak_test.py --no-stop       # continue past failures
    python3 scripts/zerofi/soak_test.py --replay        # replay saved regression snapshots
"""

import argparse
import base64
import csv
import hashlib
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

POOL_DIR = Path("pools/zerofi")
REGRESSION_DIR = Path("test_fixtures/regressions_zerofi")
CACHE_DIR = Path("account_cache")
RPC_URL = os.environ.get(
    "RPC_URL",
    os.environ.get("RPC_URL", "https://api.mainnet-beta.solana.com"),
)

POOLS = [
    {"name": "usdt_usdc", "config": "zerofi_pool_usdt_usdc.json"},
    {"name": "sol_usdt", "config": "zerofi_pool_sol_usdt.json"},
    {"name": "sol_usdc_8iwi", "config": "zerofi_pool_sol_usdc_8iwi.json"},
    {"name": "sol_usdc_4otz", "config": "zerofi_pool_sol_usdc_4otz.json"},
    {"name": "eth_usdc", "config": "zerofi_pool_eth_usdc.json"},
    {"name": "jup_usdc", "config": "zerofi_pool_jup_usdc.json"},
    {"name": "2zmmhcvq_usdc", "config": "zerofi_pool_2zmmhcvq_usdc.json"},
    {"name": "6p6xghyf_usdc", "config": "zerofi_pool_6p6xghyf_usdc.json"},
    {"name": "9bb6nfec_usdc", "config": "zerofi_pool_9bb6nfec_usdc.json"},
    {"name": "cbbtcf3a_usdc", "config": "zerofi_pool_cbbtcf3a_usdc.json"},
    {"name": "dbridgja_usdc", "config": "zerofi_pool_dbridgja_usdc.json"},
    {"name": "dezxaz8z_usdc", "config": "zerofi_pool_dezxaz8z_usdc.json"},
    {"name": "ekpqgsjt_usdc", "config": "zerofi_pool_ekpqgsjt_usdc.json"},
    {"name": "goldppdj_usdc", "config": "zerofi_pool_goldppdj_usdc.json"},
    {"name": "metaewgx_usdc", "config": "zerofi_pool_metaewgx_usdc.json"},
    {"name": "chipcat7_usdc", "config": "zerofi_pool_chipcat7_usdc.json"},
]


def compute_amount_ranges(cfg: dict, params) -> dict:
    """Compute soak test amount ranges based on vault balance percentages.

    Uses 0.001% to 50% of the OUTPUT vault balance, capped at ~20K USDC
    equivalent to avoid unrealistic deep-tier edge cases.

    Returns dict with b2q_min, b2q_max, q2b_min, q2b_max.
    """
    import struct

    oracle_bid = (
        struct.unpack_from("<d", params.pool_data, 0xB60)[0]
        if len(params.pool_data) > 0xB68
        else 1.0
    )
    oracle_ask = (
        struct.unpack_from("<d", params.pool_data, 0xB68)[0]
        if len(params.pool_data) > 0xB70
        else 1.0
    )

    USDC_CAP = 50_000_000_000
    b2q_cap = int(USDC_CAP / oracle_bid) if oracle_bid > 1e-15 else USDC_CAP
    q2b_cap = USDC_CAP

    b2q_max = min(params.quote_vault_balance // 2, b2q_cap)
    b2q_max = max(b2q_max, 1)
    b2q_min = max(1000, params.quote_vault_balance // 100_000)
    b2q_min = min(b2q_min, b2q_max)

    q2b_max = min(params.base_vault_balance // 2, q2b_cap)
    q2b_max = max(q2b_max, 1)
    q2b_min = max(1000, params.base_vault_balance // 100_000)
    q2b_min = min(q2b_min, q2b_max)

    return {
        "b2q_min": b2q_min,
        "b2q_max": b2q_max,
        "q2b_min": q2b_min,
        "q2b_max": q2b_max,
    }


def run_simulator(
    config_file: str,
    input_mint: str,
    num_points: int,
    output_csv: Path,
    refetch: bool = False,
    min_amount: int = 1_000_000,
    max_amount: int = 100_000_000,
    retries: int = 2,
    use_jupiter: bool = True,
) -> bool:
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
        "zerofi",
        "--output",
        str(output_csv),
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

    transient_errors = [
        "Block not available",
        "429 Too Many Requests",
        "503 Service Unavailable",
        "connection reset",
        "timed out",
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


def read_sim_csv(
    path: Path, min_amount: int = 0, max_amount: int = 0
) -> list[tuple[int, int]] | None:
    pairs = []
    try:
        with open(path) as f:
            for row in csv.DictReader(f):
                inp_s = row.get("input_amount")
                out_s = row.get("output_amount")
                if inp_s is None or out_s is None:
                    continue
                inp = int(inp_s)
                if min_amount and max_amount and (inp < min_amount or inp > max_amount):
                    continue
                pairs.append((inp, int(out_s)))
    except (csv.Error, ValueError) as e:
        print(f"CSV_CORRUPT({e}) ", end="", flush=True)
        return None
    return pairs


sys.path.insert(0, os.path.dirname(__file__))
from quoter import (
    ZeroFiPoolParams,
    decode_pool_params,
    get_cache_slot,
    get_quote,
    load_account_from_cache,
)


@dataclass
class FailureInfo:
    input_amt: int
    expected: int
    got: int
    diff: int


def load_pool_config(config_file: str) -> dict:
    with open(POOL_DIR / config_file) as f:
        return json.load(f)


def load_pool_state(cfg: dict, cache_dir: Path) -> tuple[ZeroFiPoolParams, int]:
    """Load all ZeroFi pool accounts from cache. Returns (params, clock_slot)."""
    pool_data = load_account_from_cache(cache_dir, cfg["id"])
    extra_a = load_account_from_cache(cache_dir, cfg["extraA"])
    extra_b = load_account_from_cache(cache_dir, cfg["extraB"])
    base_vault = load_account_from_cache(cache_dir, cfg["baseVault"])
    quote_vault = load_account_from_cache(cache_dir, cfg["quoteVault"])
    params = decode_pool_params(pool_data, extra_a, extra_b, base_vault, quote_vault)
    clock_slot = get_cache_slot(cache_dir, cfg["id"])
    return params, clock_slot


def validate_direction(
    params: ZeroFiPoolParams,
    clock_slot: int,
    direction: str,
    sim_pairs: list[tuple[int, int]],
    use_jupiter: bool = True,
) -> tuple[int, int, FailureInfo | None]:
    is_b2q = direction == "b2q"
    passed = 0
    failed = 0
    first_failure = None

    for inp, expected in sim_pairs:
        try:
            got = get_quote(params, inp, is_base_to_quote=is_b2q, clock_slot=clock_slot)
        except Exception:
            got = -1

        if expected == 0:
            if got != 0:
                failed += 1
                first_failure = FailureInfo(inp, expected, got, got)
                return passed, failed, first_failure
            passed += 1
            continue

        if abs(got - expected) <= 1:
            passed += 1
        else:
            failed += 1
            first_failure = FailureInfo(inp, expected, got, got - expected)
            return passed, failed, first_failure

    return passed, failed, first_failure


def _state_hash(pool_data: bytes, clock_slot: int) -> str:
    h = hashlib.sha256(pool_data + clock_slot.to_bytes(8, "little")).hexdigest()
    return h[:8]


def _load_full_cache_entry(cache_dir: Path, pubkey: str) -> dict:
    """Load the full cache entry (data + owner + lamports) for a pubkey."""
    cache_file = cache_dir / f"{pubkey}.json"
    with open(cache_file) as f:
        return json.load(f)


def save_regression_snapshot(
    pool_name: str,
    config_file: str,
    direction: str,
    input_amount: int,
    expected: int,
    params: ZeroFiPoolParams,
    clock_slot: int,
    cfg: dict,
    cache_dir: Path,
    use_jupiter: bool = True,
):
    """Save a failing test case as a self-contained regression snapshot.

    Stores full account cache entries (data + owner + lamports + slot) for all
    pool-related accounts, enabling trace generation via --accounts-dir.
    """
    REGRESSION_DIR.mkdir(parents=True, exist_ok=True)

    accounts = {}
    for role, pubkey in cfg.items():
        if isinstance(pubkey, str) and len(pubkey) > 30:
            try:
                accounts[pubkey] = _load_full_cache_entry(cache_dir, pubkey)
            except FileNotFoundError:
                pass

    snap = {
        "pool_name": pool_name,
        "config_file": config_file,
        "direction": direction,
        "input_amount": input_amount,
        "expected_output": expected,
        "clock_slot": clock_slot,
        "use_jupiter": use_jupiter,
        "pool_data": base64.b64encode(params.pool_data).decode(),
        "extra_a_data": base64.b64encode(params.extra_a_data).decode(),
        "extra_b_data": base64.b64encode(params.extra_b_data).decode(),
        "base_vault_data": base64.b64encode(
            load_account_from_cache(cache_dir, cfg["baseVault"])
        ).decode(),
        "quote_vault_data": base64.b64encode(
            load_account_from_cache(cache_dir, cfg["quoteVault"])
        ).decode(),
        "accounts": accounts,
        "pool_config": cfg,
    }
    state_h = _state_hash(params.pool_data, clock_slot)
    fname = f"{pool_name}_{direction}_{input_amount}_{state_h}.json"
    path = REGRESSION_DIR / fname
    with open(path, "w") as f:
        json.dump(snap, f, indent=2)
    print(f"    Saved regression snapshot: {path}")
    return path


def replay_regressions(verbose: bool = False) -> tuple[int, int]:
    """Replay all saved ZeroFi regression snapshots. Returns (passed, failed)."""
    if not REGRESSION_DIR.exists():
        print("No regression directory found.")
        return 0, 0

    files = sorted(REGRESSION_DIR.glob("*.json"))
    if not files:
        print("No regression snapshots found.")
        return 0, 0

    print(f"Replaying {len(files)} ZeroFi regression snapshots...")
    passed = 0
    failed = 0

    for path in files:
        with open(path) as f:
            snap = json.load(f)

        pool_data = base64.b64decode(snap["pool_data"])
        extra_a_data = base64.b64decode(snap["extra_a_data"])
        extra_b_data = base64.b64decode(snap["extra_b_data"])
        base_vault_data = base64.b64decode(snap.get("base_vault_data", ""))
        quote_vault_data = base64.b64decode(snap.get("quote_vault_data", ""))

        inp = snap["input_amount"]
        expected = snap["expected_output"]
        direction = snap["direction"]
        name = snap["pool_name"]
        clock_slot = snap["clock_slot"]
        is_b2q = direction == "b2q"

        try:
            params = decode_pool_params(
                pool_data,
                extra_a_data,
                extra_b_data,
                base_vault_data,
                quote_vault_data,
            )
            got = get_quote(
                params,
                inp,
                is_base_to_quote=is_b2q,
                clock_slot=clock_slot,
                use_jupiter=snap.get("use_jupiter", False),
            )
        except Exception:
            got = -1

        if abs(got - expected) <= 1:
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

    if failed == 0:
        print(f"  All {passed} regressions PASS")
    else:
        print(f"  {passed} passed, {failed} FAILED")
    return passed, failed


def run_iteration(
    pools: list[dict],
    num_points: int,
    cache_dir: Path,
    use_jupiter: bool = True,
    no_stop: bool = False,
) -> tuple[int, int, list]:
    tmp_b2q = Path("/tmp/soak_zerofi_b2q.csv")
    tmp_q2b = Path("/tmp/soak_zerofi_q2b.csv")

    total_passed = 0
    total_failed = 0
    failed_infos = []

    for pool in pools:
        name = pool["name"]
        cfg = load_pool_config(pool["config"])
        base_mint = cfg["baseMint"]
        quote_mint = cfg["quoteMint"]

        print(f"  {name} b2q ", end="", flush=True)

        try:
            params, clock_slot = load_pool_state(cfg, cache_dir)
        except Exception:
            params = None

        if params:
            ranges = compute_amount_ranges(cfg, params)
        else:
            ranges = {
                "b2q_min": 10_000_000,
                "b2q_max": 500_000_000,
                "q2b_min": 10_000_000,
                "q2b_max": 500_000_000,
            }

        for direction, mint, tmp_csv, dir_label in [
            ("b2q", base_mint, tmp_b2q, f"{name} b2q"),
            ("q2b", quote_mint, tmp_q2b, f"{name} q2b"),
        ]:
            if direction == "q2b":
                print(f"  {dir_label} ", end="", flush=True)
            is_b2q = direction == "b2q"
            d_min = ranges["b2q_min"] if is_b2q else ranges["q2b_min"]
            d_max = ranges["b2q_max"] if is_b2q else ranges["q2b_max"]

            ok = run_simulator(
                pool["config"],
                mint,
                num_points,
                tmp_csv,
                refetch=True,
                min_amount=d_min,
                max_amount=d_max,
            )
            if not ok:
                print("SIM_FAIL")
                total_failed += 1
                failed_infos.append((f"{name}_{direction}", []))
                if not no_stop:
                    return total_passed, total_failed, failed_infos
                continue

            try:
                params, clock_slot = load_pool_state(cfg, cache_dir)
            except Exception as e:
                print(f"LOAD_FAIL: {e}")
                total_failed += 1
                if not no_stop:
                    return total_passed, total_failed, failed_infos
                continue

            pairs = read_sim_csv(tmp_csv, d_min, d_max)
            if pairs is None:
                print("CSV_FAIL")
                total_failed += 1
                if not no_stop:
                    return total_passed, total_failed, failed_infos
                continue

            passed, failed, first_fail = validate_direction(
                params,
                clock_slot,
                direction,
                pairs,
            )

            if failed == 0:
                total_passed += passed
                print(f"{passed}/{passed + failed} OK (max={d_max:,})")
            else:
                total_passed += passed
                total_failed += failed
                f = first_fail
                pct = f"({f.diff / f.expected:+.6%})" if f.expected else ""
                print(f"{passed}/{passed + failed} FAIL (max={d_max:,})")
                print(
                    f"    input={f.input_amt}  expected={f.expected}  got={f.got}  diff={f.diff:+d} {pct}"
                )
                failed_infos.append((f"{name}_{direction}", [f]))
                save_regression_snapshot(
                    name,
                    pool["config"],
                    direction,
                    f.input_amt,
                    f.expected,
                    params,
                    clock_slot,
                    cfg,
                    cache_dir,
                )
                if not no_stop:
                    return total_passed, total_failed, failed_infos

    return total_passed, total_failed, failed_infos


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "-n", "--iterations", type=int, default=10, help="Number of iterations (default: 10)"
    )
    ap.add_argument("--pool", type=str, help="Filter pools (comma-separated, substring match)")
    ap.add_argument(
        "--points", type=int, default=100, help="Test points per direction (default: 100)"
    )
    ap.add_argument(
        "--delay", type=float, default=1.0, help="Delay between iterations in seconds (default: 1)"
    )
    ap.add_argument(
        "--cache-dir", type=Path, default=CACHE_DIR, help="Cache dir (default: account_cache)"
    )
    ap.add_argument(
        "--replay",
        action="store_true",
        help="Replay saved regression snapshots instead of running soak test",
    )
    ap.add_argument(
        "--skip-regressions", action="store_true", help="Skip regression check before soak test"
    )
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    ap.add_argument(
        "--no-stop",
        action="store_true",
        help="Continue past failures (still saves regression snapshots)",
    )
    args = ap.parse_args()

    if args.replay:
        passed, failed = replay_regressions(verbose=args.verbose)
        sys.exit(1 if failed > 0 else 0)

    if (
        not args.skip_regressions
        and REGRESSION_DIR.exists()
        and list(REGRESSION_DIR.glob("*.json"))
    ):
        print("=== Regression check ===")
        reg_passed, reg_failed = replay_regressions(verbose=args.verbose)
        if reg_failed > 0:
            print(f"\nWARNING: {reg_failed} regression(s) failed (continuing with soak test)")
        print()

    pools = POOLS
    if args.pool:
        filters = [f.strip().lower() for f in args.pool.split(",")]
        pools = [p for p in pools if any(f in p["name"].lower() for f in filters)]

    if not pools:
        print("No pools matched filter")
        sys.exit(1)

    pool_names = ", ".join(p["name"] for p in pools)
    stop_mode = "no-stop" if args.no_stop else "fail-fast"
    print(
        f"ZeroFi soak test: {args.iterations} iterations, {len(pools)} pools ({pool_names}), "
        f"{args.points} points, {stop_mode}, routing=Jupiter v6"
    )
    print("  Amount ranges: 0.001%-50% of output vault (no tier cap)")
    print("  Tolerance: ±1 (BPF soft float rounding)")
    print()

    cumulative_passed = 0
    cumulative_failed = 0

    for i in range(1, args.iterations + 1):
        print(f"--- Iteration {i}/{args.iterations} ---")
        t0 = time.time()

        passed, failed, failed_infos = run_iteration(
            pools,
            args.points,
            args.cache_dir,
            no_stop=args.no_stop,
        )
        elapsed = time.time() - t0
        cumulative_passed += passed
        cumulative_failed += failed

        print(f"  -> {passed} passed, {failed} failed ({elapsed:.1f}s)")

        if failed > 0:
            print(f"\n  Failures in iteration {i}:")
            for suite_name, failures in failed_infos:
                print(f"  {suite_name}: {len(failures)} failed")
                for f in failures[:5]:
                    pct = f"({f.diff / f.expected:+.6%})" if f.expected else ""
                    print(f"    input={f.input_amt:>14d}  diff={f.diff:+d} {pct}")
            if not args.no_stop:
                sys.exit(1)

        if i < args.iterations:
            time.sleep(args.delay)

    if cumulative_failed > 0:
        print(
            f"\nDONE with failures: {cumulative_passed} passed, {cumulative_failed} FAILED "
            f"across {args.iterations} iterations"
        )
        sys.exit(1)

    print(f"\nALL PASSED: {cumulative_passed} total across {args.iterations} iterations")


if __name__ == "__main__":
    main()
