#!/usr/bin/env python3
"""Soak test for BisonFi quoter: refetch + simulate + validate in a loop.

Each iteration:
  1. For each pool: refetch accounts via simulator (B2Q + Q2B)
  2. Run the Python quoter against every test point
  3. On first mismatch: save regression snapshot, abort (or continue with --no-stop)

Usage:
    python3 scripts/bisonfi/soak_test.py                 # 10 iterations, all pools
    python3 scripts/bisonfi/soak_test.py -n 50           # 50 iterations
    python3 scripts/bisonfi/soak_test.py --pool 51fq     # single pool
    python3 scripts/bisonfi/soak_test.py --no-stop       # continue past failures
    python3 scripts/bisonfi/soak_test.py --replay        # replay saved regression snapshots
"""

import argparse
import base64
import csv
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

POOL_DIR = Path("pools/bisonfi")
REGRESSION_DIR = Path("test_fixtures/regressions_bisonfi")
RPC_URL = os.environ.get("RPC_URL", "https://api.mainnet-beta.solana.com")

POOLS = [
    {
        "name": "6b5l",
        "config": "bisonfi_pool_6b5l.json",
        "b2q_min": 100_000_000,
        "b2q_max": 100_000_000_000,
        "q2b_min": 100_000,
        "q2b_max": 10_000_000_000,
    },
    {
        "name": "8fnx",
        "config": "bisonfi_pool_8fnx.json",
        "b2q_min": 100_000_000,
        "b2q_max": 100_000_000_000,
        "q2b_min": 100_000,
        "q2b_max": 10_000_000_000,
    },
    {
        "name": "fjna",
        "config": "bisonfi_pool_fjna.json",
        "b2q_min": 100_000_000,
        "b2q_max": 100_000_000_000,
        "q2b_min": 100_000,
        "q2b_max": 10_000_000_000,
    },
    {
        "name": "gsu4",
        "config": "bisonfi_pool_gsu4.json",
        "b2q_min": 100_000,
        "b2q_max": 10_000_000_000,
        "q2b_min": 100_000,
        "q2b_max": 10_000_000_000,
    },
    {
        "name": "2vpj",
        "config": "bisonfi_pool_2vpj.json",
        "b2q_min": 1_000,
        "b2q_max": 10_000_000,
        "q2b_min": 100_000,
        "q2b_max": 10_000_000_000,
    },
    {
        "name": "4x3s",
        "config": "bisonfi_pool_4x3s.json",
        "b2q_min": 100_000,
        "b2q_max": 10_000_000_000,
        "q2b_min": 100_000,
        "q2b_max": 10_000_000_000,
    },
    {
        "name": "afaa",
        "config": "bisonfi_pool_afaa.json",
        "b2q_min": 10_000,
        "b2q_max": 1_000_000_000,
        "q2b_min": 100_000,
        "q2b_max": 10_000_000_000,
    },
]


def run_simulator(
    config_file: str,
    input_mint: str,
    num_points: int,
    output_csv: Path,
    refetch: bool = False,
    min_amount: int = 10_000_000,
    max_amount: int = 100_000_000_000,
    input_csv: Path | None = None,
    retries: int = 2,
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
        "bisonfi",
        "--output",
        str(output_csv),
    ]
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


def read_sim_csv(
    path: Path, min_amount: int = 0, max_amount: int = 0
) -> list[tuple[int, int]] | None:
    """Read simulator CSV, return list of (input, output) tuples.

    Optionally filter to only amounts within [min_amount, max_amount] to
    guard against corrupt CSV rows from transient simulator issues.
    Returns None if the CSV is corrupt (NUL bytes, parse errors).
    """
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
    decode_pool_params,
    get_legacy_quote,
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


def get_cache_slot(cfg: dict, cache_dir: Path) -> int:
    """Get the cache context slot from the pool account's cache file."""
    cache_file = cache_dir / f"{cfg['id']}.json"
    with open(cache_file) as f:
        return json.load(f).get("slot", 0)


def validate_direction(
    pool_data: bytes,
    cache_slot: int,
    direction: str,
    sim_pairs: list[tuple[int, int]],
    show_legacy: bool = False,
) -> tuple[int, int, FailureInfo | None]:
    """Run get_quote for each pair and compare. Returns (passed, failed, first_failure).

    If show_legacy is True, also compute old (legacy) quotes and print diffs.
    """
    params = decode_pool_params(pool_data)
    is_b2q = direction == "b2q"
    clock_slot = max(cache_slot, params.slot)

    passed = 0
    failed = 0
    first_failure = None
    legacy_diffs = []

    for inp, expected in sim_pairs:
        if expected == 0:
            continue
        try:
            got = get_quote(params, inp, is_base_to_quote=is_b2q, clock_slot=clock_slot)
        except Exception:
            got = -1

        if show_legacy:
            try:
                legacy = get_legacy_quote(
                    params, inp, is_base_to_quote=is_b2q, clock_slot=clock_slot
                )
            except Exception:
                legacy = -1
            if legacy != got:
                legacy_diffs.append((inp, expected, got, legacy))

        if abs(got - expected) <= 5:
            passed += 1
        else:
            failed += 1
            first_failure = FailureInfo(inp, expected, got, got - expected)
            return passed, failed, first_failure

    if show_legacy and legacy_diffs:
        print()
        for inp, expected, new, old in legacy_diffs:
            delta = new - old
            pct = f"{delta / old:+.6%}" if old > 0 else "N/A"
            print(f"      legacy_diff: input={inp}  new={new}  old={old}  delta={delta:+d} ({pct})")
        print(f"      ({len(legacy_diffs)}/{passed + failed} quotes differ from legacy)")

    return passed, failed, first_failure


def save_regression_snapshot(
    pool_name: str,
    config_file: str,
    direction: str,
    input_amount: int,
    expected: int,
    pool_data: bytes,
    cache_slot: int,
    cache_dir: Path = Path("account_cache"),
):
    """Save a failing test case as a self-contained regression snapshot.

    Stores all account data needed to reproduce via the simulator (pool,
    vaults, mints) so traces can be generated from the snapshot alone.
    """
    REGRESSION_DIR.mkdir(parents=True, exist_ok=True)

    config_path = POOL_DIR / config_file if not Path(config_file).exists() else Path(config_file)
    with open(config_path) as f:
        cfg = json.load(f)

    accounts = {}
    for key in ["id", "baseVault", "quoteVault", "baseMint", "quoteMint"]:
        pubkey = cfg[key]
        cache_path = cache_dir / f"{pubkey}.json"
        if cache_path.exists():
            with open(cache_path) as f:
                cached = json.load(f)
            data = cached.get("data", "")
            raw = data[0] if isinstance(data, list) else data
            accounts[pubkey] = raw

    accounts[cfg["id"]] = base64.b64encode(pool_data).decode()

    snap = {
        "pool_name": pool_name,
        "config_file": config_file,
        "direction": direction,
        "input_amount": input_amount,
        "expected_output": expected,
        "cache_slot": cache_slot,
        "pool_data": base64.b64encode(pool_data).decode(),
        "accounts": accounts,
    }
    params = decode_pool_params(pool_data)
    clock = max(cache_slot, params.slot)
    is_b2q = direction == "b2q"
    fname = f"{pool_name}_{direction}_{input_amount}.json"
    path = REGRESSION_DIR / fname
    with open(path, "w") as f:
        json.dump(snap, f, indent=2)
    print(f"    Saved regression snapshot: {path}")
    return path


def replay_regressions(verbose: bool = False) -> tuple[int, int]:
    """Replay all saved BisonFi regression snapshots. Returns (passed, failed)."""
    if not REGRESSION_DIR.exists():
        print("No regression directory found.")
        return 0, 0

    files = sorted(REGRESSION_DIR.glob("*.json"))
    if not files:
        print("No regression snapshots found.")
        return 0, 0

    print(f"Replaying {len(files)} BisonFi regression snapshots...")
    passed = 0
    failed = 0

    for path in files:
        with open(path) as f:
            snap = json.load(f)

        pool_data = base64.b64decode(snap["pool_data"])
        inp = snap["input_amount"]
        expected = snap["expected_output"]
        direction = snap["direction"]
        name = snap["pool_name"]
        cache_slot = snap.get("cache_slot", 0)
        is_b2q = direction == "b2q"

        try:
            params = decode_pool_params(pool_data)
            clock_slot = max(cache_slot, params.slot)
            got = get_quote(params, inp, is_base_to_quote=is_b2q, clock_slot=clock_slot)
        except Exception:
            got = -1

        if got == expected:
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
            if verbose:
                try:
                    params = decode_pool_params(pool_data)
                    clock_slot = max(cache_slot, params.slot)
                    get_quote(
                        params, inp, is_base_to_quote=is_b2q, clock_slot=clock_slot, debug=True
                    )
                except Exception:
                    pass

    if failed == 0:
        print(f"  All {passed} regressions PASS")
    else:
        print(f"  {passed} passed, {failed} FAILED")
    return passed, failed


def run_iteration(
    pools: list[dict],
    num_points: int,
    cache_dir: Path,
    no_stop: bool = False,
    show_legacy: bool = False,
) -> tuple[int, int, list]:
    """Run one full iteration: refetch + simulate + validate all pools.

    Returns (total_passed, total_failed, failed_infos).
    """
    tmp_b2q = Path("/tmp/soak_bison_b2q.csv")
    tmp_q2b = Path("/tmp/soak_bison_q2b.csv")

    total_passed = 0
    total_failed = 0
    failed_infos = []

    for pool in pools:
        name = pool["name"]
        cfg = load_pool_config(pool["config"])
        base_mint = cfg["baseMint"]
        quote_mint = cfg["quoteMint"]

        print(f"  {name} b2q ", end="", flush=True)
        ok = run_simulator(
            pool["config"],
            base_mint,
            num_points,
            tmp_b2q,
            refetch=True,
            min_amount=pool["b2q_min"],
            max_amount=pool["b2q_max"],
        )
        if not ok:
            print("SIM_FAIL")
            total_failed += 1
            failed_infos.append((f"{name}_b2q", []))
            return total_passed, total_failed, failed_infos

        try:
            pool_data = load_account_from_cache(cache_dir, cfg["id"])
            cache_slot = get_cache_slot(cfg, cache_dir)
        except Exception as e:
            print(f"LOAD_FAIL: {e}")
            total_failed += 1
            failed_infos.append((f"{name}_b2q", []))
            return total_passed, total_failed, failed_infos

        b2q_pairs = read_sim_csv(tmp_b2q, pool["b2q_min"], pool["b2q_max"])
        if b2q_pairs is None:
            print("CSV_CORRUPT")
            continue
        passed, failed, first_fail = validate_direction(
            pool_data, cache_slot, "b2q", b2q_pairs, show_legacy=show_legacy
        )
        total_passed += passed
        total_failed += failed
        status = "OK" if failed == 0 else "FAIL"
        print(f"{passed}/{passed + failed} {status}")

        if failed > 0:
            f = first_fail
            pct = f"({f.diff / f.expected:+.6%})" if f.expected else ""
            print(
                f"    input={f.input_amt}  expected={f.expected}  got={f.got}  diff={f.diff:+d} {pct}"
            )
            failed_infos.append((f"{name}_b2q", [f]))
            save_regression_snapshot(
                name,
                pool["config"],
                "b2q",
                f.input_amt,
                f.expected,
                pool_data,
                cache_slot,
                cache_dir=cache_dir,
            )
            return total_passed, total_failed, failed_infos

        params = decode_pool_params(pool_data)
        q2b_max = pool["q2b_max"]
        if params.base_reserve > 0:
            from quoter import DIVISOR as _DIVISOR
            from quoter import _b2q_v3_core, _resolve_mult_0, b2q_core

            mult_0 = _resolve_mult_0(params, is_b2q=False, slot_diff=0)
            pivot_base = (params.base_reserve * mult_0) // _DIVISOR
            ds = params.decimal_scale or 1
            if params.version >= 3 and params.fp_hi_u64 > 0:
                fp_hi = params.fp_hi_u64 >> 32
                fp_lo = params.fp_lo_v3
                pivot_quote = _b2q_v3_core(pivot_base, fp_hi, fp_lo) // ds
            elif params.fp_val > 0:
                pivot_quote = b2q_core(pivot_base, params.fp_val) // ds
            else:
                pivot_quote = q2b_max
            if pivot_quote > 0:
                q2b_max = min(q2b_max, pivot_quote)
        print(f"  {name} q2b ", end="", flush=True)
        ok = run_simulator(
            pool["config"],
            quote_mint,
            num_points,
            tmp_q2b,
            refetch=False,
            min_amount=pool["q2b_min"],
            max_amount=q2b_max,
        )
        if not ok:
            print("SIM_FAIL")
            total_failed += 1
            failed_infos.append((f"{name}_q2b", []))
            return total_passed, total_failed, failed_infos

        q2b_pairs = read_sim_csv(tmp_q2b, pool["q2b_min"], pool["q2b_max"])
        if q2b_pairs is None:
            print("CSV_CORRUPT")
            continue
        passed, failed, first_fail = validate_direction(
            pool_data, cache_slot, "q2b", q2b_pairs, show_legacy=show_legacy
        )
        total_passed += passed
        total_failed += failed
        status = "OK" if failed == 0 else "FAIL"
        print(f"{passed}/{passed + failed} {status}")

        if failed > 0:
            f = first_fail
            pct = f"({f.diff / f.expected:+.6%})" if f.expected else ""
            print(
                f"    input={f.input_amt}  expected={f.expected}  got={f.got}  diff={f.diff:+d} {pct}"
            )
            failed_infos.append((f"{name}_q2b", [f]))
            save_regression_snapshot(
                name,
                pool["config"],
                "q2b",
                f.input_amt,
                f.expected,
                pool_data,
                cache_slot,
                cache_dir=cache_dir,
            )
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
        "--cache-dir",
        type=Path,
        default=Path("account_cache"),
        help="Cache dir (default: account_cache)",
    )
    ap.add_argument(
        "--replay",
        action="store_true",
        help="Replay saved regression snapshots instead of running soak test",
    )
    ap.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Verbose output (show debug on replay failures)",
    )
    ap.add_argument(
        "--legacy", action="store_true", help="Show legacy fee comparison (old vs new quotes)"
    )
    args = ap.parse_args()

    if args.replay:
        passed, failed = replay_regressions(verbose=args.verbose)
        sys.exit(1 if failed > 0 else 0)

    pools = POOLS
    if args.pool:
        filters = [f.strip().lower() for f in args.pool.split(",")]
        pools = [p for p in pools if any(f in p["name"].lower() for f in filters)]

    if not pools:
        print("No pools matched filter")
        sys.exit(1)

    pool_names = ", ".join(p["name"] for p in pools)
    stop_mode = "fail-fast"
    print(
        f"BisonFi soak test: {args.iterations} iterations, {len(pools)} pools ({pool_names}), "
        f"{args.points} points, {stop_mode}"
    )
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
            show_legacy=args.legacy,
        )
        elapsed = time.time() - t0
        cumulative_passed += passed
        cumulative_failed += failed

        print(f"  -> {passed} passed, {failed} failed ({elapsed:.1f}s)")

        if failed > 0:
            print(f"\nABORT: failures in iteration {i}")
            for suite_name, failures in failed_infos:
                print(f"  {suite_name}: {len(failures)} failed")
                for f in failures[:5]:
                    pct = f"({f.diff / f.expected:+.6%})" if f.expected else ""
                    print(f"    input={f.input_amt:>14d}  diff={f.diff:+d} {pct}")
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
