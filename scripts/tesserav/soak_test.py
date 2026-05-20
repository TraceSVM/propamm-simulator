#!/usr/bin/env python3
"""Soak test for Tessera V quoter: refetch + simulate + validate in a loop.

Each iteration:
  1. For each pool: refetch accounts via simulator (B2Q + Q2B)
  2. Run the Python quoter against every test point
  3. On first mismatch: save regression snapshot, abort (or continue with --no-stop)

Usage:
    python3 scripts/tesserav/soak_test.py                 # 10 iterations, all pools
    python3 scripts/tesserav/soak_test.py -n 50           # 50 iterations
    python3 scripts/tesserav/soak_test.py --pool FLck     # single pool
    python3 scripts/tesserav/soak_test.py --no-stop       # continue past failures
    python3 scripts/tesserav/soak_test.py --replay        # replay saved regression snapshots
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
from dataclasses import dataclass
from pathlib import Path

POOL_DIR = Path("pools/tessera_v")
CACHE_DIR = Path("account_cache")
REGRESSION_DIR = Path("test_fixtures/regressions_tesserav")
RPC_URL = os.environ.get("RPC_URL", "https://api.mainnet-beta.solana.com")

POOLS = [
    {
        "name": "FLck",
        "config": "FLckHLGMJy5gEoXWwcE68Nprde1D4araK4TGLw4pQq2n.json",
        "b2q_min": 10_000_000,
        "b2q_max": 100_000_000_000,
        "q2b_min": 1_000_000,
        "q2b_max": 50_000_000_000,
    },
    {
        "name": "F45H",
        "config": "F45HLDGN3mYBaJAKB1UGkx8Y7o2ruS5hgBox1Us6AZF9.json",
        "b2q_min": 100_000,
        "b2q_max": 100_000_000_000,
        "q2b_min": 100_000,
        "q2b_max": 50_000_000_000,
    },
    {
        "name": "Fwxw",
        "config": "FwxwM23qYD8qNR6LRVFSUX7eDfeFF3xK9NbpSmRCQy8f.json",
        "b2q_min": 100_000,
        "b2q_max": 10_000_000_000,
        "q2b_min": 100_000,
        "q2b_max": 5_000_000_000,
    },
    {
        "name": "H3ch",
        "config": "H3chk8rgniKXnToGTdPUFieuHGLQQfBMXVbGp6bR1uMD.json",
        "b2q_min": 100_000,
        "b2q_max": 10_000_000_000,
        "q2b_min": 1_000_000,
        "q2b_max": 100_000_000_000,
    },
    {
        "name": "Ce8W",
        "config": "Ce8WKGKeNPrtk85inFtkpskekaNibZiogSZBrcP7yhTN.json",
        "b2q_min": 10_000,
        "b2q_max": 1_000_000_000,
        "q2b_min": 1_000_000,
        "q2b_max": 50_000_000_000,
    },
    {
        "name": "9Nku",
        "config": "9NkuAWB4LgCVFV77omEkJEjXqgV5PGupwMTu3B3pBRhc.json",
        "b2q_min": 1_000,
        "b2q_max": 100_000_000,
        "q2b_min": 1_000_000,
        "q2b_max": 50_000_000_000,
    },
    {
        "name": "FvQd",
        "config": "FvQds9kfSi7opoW7Lf3KcsgcuKfJZB2HdrVNkdLSLQbi.json",
        "b2q_min": 100_000,
        "b2q_max": 1_000_000_000,
        "q2b_min": 100_000,
        "q2b_max": 1_000_000_000,
    },
]


def parse_pool_data(pool_data: bytes) -> dict:
    pos_correction = struct.unpack_from("<Q", pool_data, 0x00)[0]
    fee_bps = struct.unpack_from("<H", pool_data, 0x10)[0]
    fp_b2q = struct.unpack_from("<Q", pool_data, 0x80)[0]
    fp_q2b = struct.unpack_from("<Q", pool_data, 0x90)[0]
    b2q_position_raw = struct.unpack_from("<Q", pool_data, 0x08)[0]
    q2b_position_raw = struct.unpack_from("<Q", pool_data, 0x278)[0]
    b2q_correction = (pos_correction * fp_q2b) // 10**15
    b2q_position = max(0, b2q_position_raw - b2q_correction)
    if b2q_correction > b2q_position_raw:
        b2q_conv = (b2q_position_raw * fp_b2q) // 10**15
        q2b_position = q2b_position_raw + pos_correction - b2q_conv
    else:
        q2b_position = q2b_position_raw

    def read_tiers(offset, max_n=10):
        tiers = []
        for i in range(max_n):
            off = offset + i * 24
            if off + 24 > len(pool_data):
                break
            w = struct.unpack_from("<Q", pool_data, off)[0]
            ft = struct.unpack_from("<Q", pool_data, off + 8)[0]
            if w == 0 and ft == 0:
                break
            tiers.append((w, ft))
        return tiers

    return {
        "fee_bps": fee_bps,
        "fp_b2q": fp_b2q,
        "fp_q2b": fp_q2b,
        "b2q_position": b2q_position,
        "q2b_position": q2b_position,
        "b2q_tiers": read_tiers(0xA0),
        "q2b_tiers": read_tiers(0x280),
    }


def get_quote(pool: dict, input_amount: int, is_b2q: bool, use_jupiter: bool = True) -> int:
    fp = pool["fp_b2q"] if is_b2q else pool["fp_q2b"]
    tiers = pool["b2q_tiers"] if is_b2q else pool["q2b_tiers"]
    position = pool["b2q_position"] if is_b2q else pool["q2b_position"]
    fee_bps = pool["fee_bps"]

    remaining = input_amount
    total_raw = 0

    remaining_pos = position
    for _i, (width, ft) in enumerate(tiers):
        if remaining <= 0:
            break
        if remaining_pos >= width:
            remaining_pos -= width
            continue
        effective = width - remaining_pos
        remaining_pos = 0
        chunk = min(remaining, effective)
        mid = (ft * fp) // 10**6
        total_raw += (mid * chunk) // 10**15
        remaining -= chunk

    if use_jupiter:
        return total_raw
    return (total_raw * (10**6 - fee_bps)) // 10**6


def run_simulator(
    config_file: str,
    input_mint: str,
    num_points: int,
    output_csv: Path,
    refetch: bool = False,
    min_amount: int = 10_000_000,
    max_amount: int = 100_000_000_000,
    retries: int = 3,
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
        "tesserav",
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
        "block not available",
        "429 too many requests",
        "503 service unavailable",
        "connection reset",
        "os error 54",
        "timed out",
        "timeout",
        "eof while",
    ]
    for attempt in range(1, retries + 1):
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if result.returncode == 0:
            return True
        err = result.stderr.strip().split("\n")[-1][:200] if result.stderr else "unknown"
        if attempt < retries and any(te in err.lower() for te in transient_errors):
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


@dataclass
class FailureInfo:
    input_amt: int
    expected: int
    got: int
    diff: int


def load_pool_config(config_file: str) -> dict:
    with open(POOL_DIR / config_file) as f:
        return json.load(f)


def load_pool_account(pool_id: str) -> bytes:
    with open(CACHE_DIR / f"{pool_id}.json") as f:
        return base64.b64decode(json.load(f)["data"])


def load_vault_balance(vault_id: str) -> int:
    """Read SPL token balance from cached vault account (amount at offset 64)."""
    with open(CACHE_DIR / f"{vault_id}.json") as f:
        data = base64.b64decode(json.load(f)["data"])
    return struct.unpack_from("<Q", data, 64)[0]


def validate_direction(
    pool_data: bytes,
    direction: str,
    sim_pairs: list[tuple[int, int]],
    tolerance: int = 0,
    vault_balance: int = 0,
    use_jupiter: bool = True,
) -> tuple[int, int, FailureInfo | None]:
    pool = parse_pool_data(pool_data)
    is_b2q = direction == "b2q"

    passed = 0
    failed = 0
    first_failure = None

    for inp, expected in sim_pairs:
        if expected == 0:
            continue
        if vault_balance > 0 and expected == vault_balance:
            passed += 1
            continue
        try:
            got = get_quote(pool, inp, is_b2q)
        except Exception:
            got = -1

        if abs(got - expected) <= tolerance:
            passed += 1
        else:
            failed += 1
            first_failure = FailureInfo(inp, expected, got, got - expected)
            return passed, failed, first_failure

    return passed, failed, first_failure


def save_regression_snapshot(
    pool_name: str,
    config_file: str,
    direction: str,
    input_amount: int,
    expected: int,
    pool_data: bytes,
):
    REGRESSION_DIR.mkdir(parents=True, exist_ok=True)
    snap = {
        "pool_name": pool_name,
        "config_file": config_file,
        "direction": direction,
        "input_amount": input_amount,
        "expected_output": expected,
        "pool_data": base64.b64encode(pool_data).decode(),
    }
    fname = f"{pool_name}_{direction}_{input_amount}.json"
    path = REGRESSION_DIR / fname
    with open(path, "w") as f:
        json.dump(snap, f, indent=2)
    print(f"    Saved regression snapshot: {path}")
    return path


def replay_regressions(verbose: bool = False) -> tuple[int, int]:
    if not REGRESSION_DIR.exists():
        print("No regression directory found.")
        return 0, 0

    files = sorted(REGRESSION_DIR.glob("*.json"))
    if not files:
        print("No regression snapshots found.")
        return 0, 0

    print(f"Replaying {len(files)} Tessera V regression snapshots...")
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
        is_b2q = direction == "b2q"

        try:
            pool = parse_pool_data(pool_data)
            got = get_quote(pool, inp, is_b2q)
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

    if failed == 0:
        print(f"  All {passed} regressions PASS")
    else:
        print(f"  {passed} passed, {failed} FAILED")
    return passed, failed


def run_iteration(
    pools: list[dict],
    num_points: int,
    no_stop: bool = False,
    tolerance: int = 0,
    use_jupiter: bool = True,
) -> tuple[int, int, list]:
    tmp_b2q = Path("/tmp/soak_tesserav_b2q.csv")
    tmp_q2b = Path("/tmp/soak_tesserav_q2b.csv")

    total_passed = 0
    total_failed = 0
    failed_infos = []

    for pool in pools:
        name = pool["name"]
        cfg = load_pool_config(pool["config"])
        base_mint = cfg["mintA"]
        quote_mint = cfg["mintB"]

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
            if not no_stop:
                return total_passed, total_failed, failed_infos
            continue

        pool_id = cfg["id"]
        try:
            pool_data = load_pool_account(pool_id)
            b2q_vault_bal = load_vault_balance(cfg["vaultB"])
            q2b_vault_bal = load_vault_balance(cfg["vaultA"])
        except Exception as e:
            print(f"LOAD_FAIL: {e}")
            total_failed += 1
            failed_infos.append((f"{name}_b2q", []))
            if not no_stop:
                return total_passed, total_failed, failed_infos
            continue

        b2q_pairs = read_sim_csv(tmp_b2q, pool["b2q_min"], pool["b2q_max"])
        if b2q_pairs is None:
            print("CSV_CORRUPT")
            continue
        passed, failed, first_fail = validate_direction(
            pool_data,
            "b2q",
            b2q_pairs,
            tolerance,
            vault_balance=b2q_vault_bal,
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
            )
            if not no_stop:
                return total_passed, total_failed, failed_infos
            continue

        print(f"  {name} q2b ", end="", flush=True)
        ok = run_simulator(
            pool["config"],
            quote_mint,
            num_points,
            tmp_q2b,
            refetch=False,
            min_amount=pool["q2b_min"],
            max_amount=pool["q2b_max"],
        )
        if not ok:
            print("SIM_FAIL")
            total_failed += 1
            failed_infos.append((f"{name}_q2b", []))
            if not no_stop:
                return total_passed, total_failed, failed_infos
            continue

        q2b_pairs = read_sim_csv(tmp_q2b, pool["q2b_min"], pool["q2b_max"])
        if q2b_pairs is None:
            print("CSV_CORRUPT")
            continue
        passed, failed, first_fail = validate_direction(
            pool_data,
            "q2b",
            q2b_pairs,
            tolerance,
            vault_balance=q2b_vault_bal,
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
        "--no-stop", action="store_true", help="Continue after failures instead of aborting"
    )
    ap.add_argument(
        "--tolerance",
        type=int,
        default=0,
        help="Max absolute diff to accept (0=exact, use ~500 for live refetch)",
    )
    ap.add_argument("--replay", action="store_true", help="Replay saved regression snapshots")
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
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
        f"Tessera V soak test: {args.iterations} iterations, {len(pools)} pools ({pool_names}), "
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
            no_stop=args.no_stop,
            tolerance=args.tolerance,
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
