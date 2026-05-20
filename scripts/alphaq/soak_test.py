#!/usr/bin/env python3
"""Soak test for AlphaQ quoter: refetch + simulate + validate in a loop.

Each iteration:
  1. For each pool: refetch accounts via simulator (A2B + B2A)
  2. Run the Python quoter against every test point
  3. On first mismatch: save regression snapshot, abort (or continue with --no-stop)

Usage:
    python3 scripts/alphaq/soak_test.py                 # 10 iterations, all pools
    python3 scripts/alphaq/soak_test.py -n 50           # 50 iterations
    python3 scripts/alphaq/soak_test.py --pool has2     # single pool
    python3 scripts/alphaq/soak_test.py --no-stop       # continue past failures
    python3 scripts/alphaq/soak_test.py --replay        # replay saved regression snapshots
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

POOL_DIR = Path("pools/alphaq")
REGRESSION_DIR = Path("test_fixtures/regressions_alphaq")
RPC_URL = os.environ.get("RPC_URL", "https://api.mainnet-beta.solana.com")

MAX_PCT = 50

POOLS = [
    {
        "name": "pi9n",
        "config": "alphaq_pool_pi9n.json",
        "mint_a": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 1_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "2o43",
        "config": "alphaq_pool_2o43.json",
        "mint_a": "2u1tszSeqZ3qBWF3uNGPFc8TzMk2tdiwknnRMWGWjGWH",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 1_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "fvz9",
        "config": "alphaq_pool_fvz9.json",
        "mint_a": "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 1_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "6r3l",
        "config": "alphaq_pool_6r3l.json",
        "mint_a": "USDSwr9ApdHk5bvJKMjzff41FfuX8bSxdKcR81vTwcA",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 1_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "61lm",
        "config": "alphaq_pool_61lm.json",
        "mint_a": "AvZZF1YaZDziPY2RCK4oJrRVrbN3mTD9NL24hPeaZeUj",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 1_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "9xph",
        "config": "alphaq_pool_9xph.json",
        "mint_a": "USD1ttGY1N17NEEHLmELoaybftRBUSErhqYiQzvEmuB",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 1_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "2yr8",
        "config": "alphaq_pool_2yr8.json",
        "mint_a": "CASHx9KJUStyftLFWGvEVf59SGeG9sh5FfcnZMVPCASH",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 1_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "2nap",
        "config": "alphaq_pool_2nap.json",
        "mint_a": "JuprjznTrTSp2UFa3ZBUFgwdAmtZCq4MQCwysN55USD",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 1_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "7cxr",
        "config": "alphaq_pool_7cxr.json",
        "mint_a": "USD1ttGY1N17NEEHLmELoaybftRBUSErhqYiQzvEmuB",
        "mint_b": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
        "a2b_min": 1_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "9A6E",
        "config": "alphaq_pool_9A6E.json",
        "mint_a": "JuprjznTrTSp2UFa3ZBUFgwdAmtZCq4MQCwysN55USD",
        "mint_b": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
        "a2b_min": 1_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "28ly",
        "config": "alphaq_pool_28ly.json",
        "mint_a": "CreiuhfwdWCN5mJbMJtA9bBpYQrQF2tCBuZwSPWfpump",
        "mint_b": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
        "a2b_min": 10_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "has2",
        "config": "alphaq_pool_has2.json",
        "mint_a": "So11111111111111111111111111111111111111112",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 10_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "2sbl",
        "config": "alphaq_pool_2sbl.json",
        "mint_a": "HmBdm8vbisABUjkxms6ZUnoaXbfwFM6ymxShWfAENaoi",
        "mint_b": "So11111111111111111111111111111111111111112",
        "a2b_min": 10_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "47sc",
        "config": "alphaq_pool_47sc.json",
        "mint_a": "oreoU2P8bN6jkk3jbaiVxYnG1dCXcYxwhwyK9jSybcp",
        "mint_b": "So11111111111111111111111111111111111111112",
        "a2b_min": 10_000_000,
        "b2a_min": 1_000_000,
    },
    {
        "name": "soza",
        "config": "alphaq_pool_soza.json",
        "mint_a": "3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh",
        "mint_b": "cbbtcf3aa214zXHbiAZQwf4122FBYbraNdFqgw4iMij",
        "a2b_min": 10_000,
        "a2b_max": 5_000_000,
        "b2a_min": 10_000,
        "b2a_max": 5_000_000,
    },
    {
        "name": "hkh9",
        "config": "alphaq_pool_hkh9.json",
        "mint_a": "J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn",
        "mint_b": "So11111111111111111111111111111111111111112",
        "a2b_min": 10_000_000,
        "b2a_min": 10_000_000,
    },
    {
        "name": "c2gd",
        "config": "alphaq_pool_c2gd.json",
        "mint_a": "jupSoLaHXQiZZTSfEWMTRRgpnyFm8f6sZdosWBjx93v",
        "mint_b": "So11111111111111111111111111111111111111112",
        "a2b_min": 10_000_000,
        "b2a_min": 10_000_000,
    },
    {
        "name": "dbty",
        "config": "alphaq_pool_dbty.json",
        "mint_a": "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So",
        "mint_b": "So11111111111111111111111111111111111111112",
        "a2b_min": 10_000_000,
        "b2a_min": 10_000_000,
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
        "alphaq",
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
    """Read simulator CSV, return list of (input, output) tuples."""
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
    decode_market_params,
    get_quote,
    get_vault_balance,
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


def validate_direction(
    market_data: bytes,
    vault_a_balance: int,
    direction: str,
    sim_pairs: list[tuple[int, int]],
) -> tuple[int, int, FailureInfo | None]:
    """Run get_quote for each pair and compare. Returns (passed, failed, first_failure)."""
    market_params = decode_market_params(market_data)
    is_a2b = direction == "a2b"

    passed = 0
    failed = 0

    for inp, expected in sim_pairs:
        if expected == 0:
            continue
        try:
            got = get_quote(market_params, vault_a_balance, inp, is_a_to_b=is_a2b)
        except Exception:
            got = -1

        if abs(got - expected) <= 1:
            passed += 1
        else:
            failed += 1
            first_failure = FailureInfo(inp, expected, got, got - expected)
            return passed, failed, first_failure

    return passed, failed, None


def save_regression_snapshot(
    pool_name: str,
    config_file: str,
    direction: str,
    input_amount: int,
    expected: int,
    market_data: bytes,
    vault_a_data: bytes,
    vault_a_balance: int,
):
    """Save a failing test case as a self-contained regression snapshot."""
    REGRESSION_DIR.mkdir(parents=True, exist_ok=True)
    snap = {
        "pool_name": pool_name,
        "config_file": config_file,
        "direction": direction,
        "input_amount": input_amount,
        "expected_output": expected,
        "vault_a_balance": vault_a_balance,
        "market_data": base64.b64encode(market_data).decode(),
        "vault_a_data": base64.b64encode(vault_a_data).decode(),
    }
    fname = f"{pool_name}_{direction}_{input_amount}.json"
    path = REGRESSION_DIR / fname
    with open(path, "w") as f:
        json.dump(snap, f, indent=2)
    print(f"    Saved regression snapshot: {path}")
    return path


def replay_regressions(verbose: bool = False) -> tuple[int, int]:
    """Replay all saved AlphaQ regression snapshots. Returns (passed, failed)."""
    if not REGRESSION_DIR.exists():
        print("No regression directory found.")
        return 0, 0

    files = sorted(REGRESSION_DIR.glob("*.json"))
    if not files:
        print("No regression snapshots found.")
        return 0, 0

    print(f"Replaying {len(files)} AlphaQ regression snapshots...")
    passed = 0
    failed = 0

    for path in files:
        with open(path) as f:
            snap = json.load(f)

        market_data = base64.b64decode(snap["market_data"])
        inp = snap["input_amount"]
        expected = snap["expected_output"]
        direction = snap["direction"]
        name = snap["pool_name"]
        is_a2b = direction == "a2b"

        if "vault_a_balance" in snap:
            vault_a_balance = snap["vault_a_balance"]
        elif "vault_a_data" in snap:
            vault_a_data = base64.b64decode(snap["vault_a_data"])
            vault_a_balance = get_vault_balance(vault_a_data)
        else:
            print(f"  SKIP {path.name} (missing vault_a data)")
            continue

        try:
            market_params = decode_market_params(market_data)
            got = get_quote(market_params, vault_a_balance, inp, is_a_to_b=is_a2b)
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
    no_stop: bool = False,
) -> tuple[int, int, list]:
    """Run one full iteration: refetch + simulate + validate all pools."""
    tmp_a2b = Path("/tmp/soak_alphaq_a2b.csv")
    tmp_b2a = Path("/tmp/soak_alphaq_b2a.csv")

    total_passed = 0
    total_failed = 0
    failed_infos = []

    for pool in pools:
        name = pool["name"]
        cfg = load_pool_config(pool["config"])
        pool_id = cfg["id"]
        market_state_id = cfg["marketState"]
        vault_a_id = cfg["vaultA"]
        vault_b_id = cfg["vaultB"]
        max_pct = pool.get("max_pct", MAX_PCT)

        try:
            va_bal = get_vault_balance(load_account_from_cache(cache_dir, vault_a_id))
            vb_bal = get_vault_balance(load_account_from_cache(cache_dir, vault_b_id))
        except Exception:
            va_bal, vb_bal = 0, 0

        a2b_max = (
            max(vb_bal * max_pct // 100, pool["a2b_min"] * 10) if vb_bal else pool["a2b_min"] * 1000
        )
        b2a_max = (
            max(va_bal * max_pct // 100, pool["b2a_min"] * 10) if va_bal else pool["b2a_min"] * 1000
        )

        print(f"  {name} a2b (max={a2b_max:,}) ", end="", flush=True)
        ok = run_simulator(
            pool["config"],
            pool["mint_a"],
            num_points,
            tmp_a2b,
            refetch=True,
            min_amount=pool["a2b_min"],
            max_amount=a2b_max,
        )
        if not ok:
            print("SIM_FAIL")
            total_failed += 1
            failed_infos.append((f"{name}_a2b", []))
            if not no_stop:
                return total_passed, total_failed, failed_infos
            continue

        try:
            market_data = load_account_from_cache(cache_dir, pool_id)
            vault_a_id = cfg["vaultA"]
            vault_a_data = load_account_from_cache(cache_dir, vault_a_id)
            vault_a_balance = get_vault_balance(vault_a_data)
        except Exception as e:
            print(f"LOAD_FAIL: {e}")
            total_failed += 1
            failed_infos.append((f"{name}_a2b", []))
            if not no_stop:
                return total_passed, total_failed, failed_infos
            continue

        a2b_pairs = read_sim_csv(tmp_a2b, pool["a2b_min"], a2b_max)
        if a2b_pairs is None:
            print("CSV_CORRUPT")
            continue
        passed, failed, first_fail = validate_direction(
            market_data,
            vault_a_balance,
            "a2b",
            a2b_pairs,
        )
        total_passed += passed
        total_failed += failed
        if passed + failed == 0:
            zero_rows = sum(1 for _, o in a2b_pairs if o == 0)
            status = f"SKIP ({zero_rows} sim-zero rows; pool may be degenerate for a2b)"
        else:
            status = "OK" if failed == 0 else "FAIL"
        print(f"{passed}/{passed + failed} {status}")

        if failed > 0:
            f = first_fail
            pct = f"({f.diff / f.expected:+.6%})" if f.expected else ""
            print(
                f"    input={f.input_amt}  expected={f.expected}  got={f.got}  diff={f.diff:+d} {pct}"
            )
            failed_infos.append((f"{name}_a2b", [f]))
            save_regression_snapshot(
                name,
                pool["config"],
                "a2b",
                f.input_amt,
                f.expected,
                market_data,
                vault_a_data,
                vault_a_balance,
            )
            if not no_stop:
                return total_passed, total_failed, failed_infos
            continue

        try:
            va_bal_fresh = get_vault_balance(load_account_from_cache(cache_dir, vault_a_id))
            b2a_max = max(va_bal_fresh * max_pct // 100, pool["b2a_min"] * 10)
        except Exception:
            pass
        print(f"  {name} b2a (max={b2a_max:,}) ", end="", flush=True)
        ok = run_simulator(
            pool["config"],
            pool["mint_b"],
            num_points,
            tmp_b2a,
            refetch=False,
            min_amount=pool["b2a_min"],
            max_amount=b2a_max,
        )
        if not ok:
            print("SIM_FAIL")
            total_failed += 1
            failed_infos.append((f"{name}_b2a", []))
            if not no_stop:
                return total_passed, total_failed, failed_infos
            continue

        b2a_pairs = read_sim_csv(tmp_b2a, pool["b2a_min"], b2a_max)
        if b2a_pairs is None:
            print("CSV_CORRUPT")
            continue
        passed, failed, first_fail = validate_direction(
            market_data,
            vault_a_balance,
            "b2a",
            b2a_pairs,
        )
        total_passed += passed
        total_failed += failed
        if passed + failed == 0:
            zero_rows = sum(1 for _, o in b2a_pairs if o == 0)
            status = f"SKIP ({zero_rows} sim-zero rows; pool may be degenerate for b2a)"
        else:
            status = "OK" if failed == 0 else "FAIL"
        print(f"{passed}/{passed + failed} {status}")

        if failed > 0:
            f = first_fail
            pct = f"({f.diff / f.expected:+.6%})" if f.expected else ""
            print(
                f"    input={f.input_amt}  expected={f.expected}  got={f.got}  diff={f.diff:+d} {pct}"
            )
            failed_infos.append((f"{name}_b2a", [f]))
            save_regression_snapshot(
                name,
                pool["config"],
                "b2a",
                f.input_amt,
                f.expected,
                market_data,
                vault_a_data,
                vault_a_balance,
            )
            if not no_stop:
                return total_passed, total_failed, failed_infos
            continue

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
        "--no-stop", action="store_true", help="Continue after failures instead of aborting"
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
    stop_mode = "no-stop" if args.no_stop else "fail-fast"
    print(
        f"AlphaQ soak test: {args.iterations} iterations, {len(pools)} pools ({pool_names}), "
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
            no_stop=args.no_stop,
        )
        elapsed = time.time() - t0
        cumulative_passed += passed
        cumulative_failed += failed

        print(f"  -> {passed} passed, {failed} failed ({elapsed:.1f}s)")

        if failed > 0 and not args.no_stop:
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
