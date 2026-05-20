#!/usr/bin/env python3
"""Soak test for Humidifi quoter: refetch + simulate + validate in a loop.

Each iteration:
  1. For each pool: refetch accounts via simulator (B2Q), derive Q2B inputs
  2. Convert simulator CSVs to test format
  3. Run the Python quoter against every test point
  4. On first mismatch: save regression snapshot, abort (or continue with --no-stop)

Usage:
    python3 scripts/humidifi/soak_test.py                # 10 iterations, all pools
    python3 scripts/humidifi/soak_test.py -n 50          # 50 iterations
    python3 scripts/humidifi/soak_test.py --pool hykb    # single pool
    python3 scripts/humidifi/soak_test.py --points 50    # 50 test points per direction
    python3 scripts/humidifi/soak_test.py --replay        # replay saved regression snapshots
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

POOL_DIR = Path("pools/humidifi")
REGRESSION_DIR = Path("test_fixtures/regressions_humidifi")
RPC_URL = os.environ.get("RPC_URL", "https://api.mainnet-beta.solana.com")

EXCLUDED_POOLS: set[str] = set()


def discover_pools() -> list[dict]:
    pools = []
    default_cfg = POOL_DIR / "pool_config.json"
    if default_cfg.exists():
        with open(default_cfg) as f:
            cfg = json.load(f)
        pools.append(
            {
                "name": "db3s",
                "config_file": "pool_config.json",
                "base_mint": cfg["baseMint"],
                "quote_mint": cfg["quoteMint"],
            }
        )
    for cfg_path in sorted(POOL_DIR.glob("pool_config_*.json")):
        name = cfg_path.stem.replace("pool_config_", "")
        if name in EXCLUDED_POOLS:
            continue
        with open(cfg_path) as f:
            cfg = json.load(f)
        pools.append(
            {
                "name": name,
                "config_file": cfg_path.name,
                "base_mint": cfg["baseMint"],
                "quote_mint": cfg["quoteMint"],
            }
        )
    return pools


def run_simulator(
    pool_config: str,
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
        str(POOL_DIR / pool_config),
        "--input-mint",
        input_mint,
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


def sim_csv_to_test_csv(sim_csv: Path, test_csv: Path) -> int:
    rows = []
    with open(sim_csv, errors="replace") as f:
        for row in csv.DictReader(f):
            inp = row.get("input_amount")
            out = row.get("output_amount")
            if inp is None or out is None:
                continue
            rows.append({"input": inp, "expected": out})
    with open(test_csv, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["input", "expected"])
        writer.writeheader()
        writer.writerows(rows)
    return sum(1 for r in rows if int(r["expected"]) > 0)


def b2q_outputs_to_q2b_input_csv(b2q_sim_csv: Path, q2b_input_csv: Path) -> int:
    rows = []
    with open(b2q_sim_csv, errors="replace") as f:
        for row in csv.DictReader(f):
            out_str = row.get("output_amount")
            if out_str is None:
                continue
            output = int(out_str)
            if output > 0:
                rows.append(
                    {"input_amount": str(output), "output_amount": "0", "price_per_unit": "0"}
                )
    if not rows:
        return 0
    with open(q2b_input_csv, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["input_amount", "output_amount", "price_per_unit"])
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


sys.path.insert(0, os.path.dirname(__file__))
from quoter import (
    FailureInfo,
    decrypt_pool_params,
    get_quote,
    get_token_balance_from_cache,
    load_account_from_cache,
    load_pool_from_config,
)


@dataclass
class SuiteResult:
    name: str
    passed: int
    failed: int
    skipped: int
    failures: list[FailureInfo]


def load_pool_config(config_file: str) -> dict:
    with open(POOL_DIR / config_file) as f:
        return json.load(f)


def load_accounts(cfg: dict, cache_dir: Path):
    """Load raw account data for a pool. Returns (pool_data, base_vault_data, quote_vault_data, cache_slot)."""
    pool_data = load_account_from_cache(cache_dir, cfg["id"])
    base_vault_data = load_account_from_cache(cache_dir, cfg["baseVault"])
    quote_vault_data = load_account_from_cache(cache_dir, cfg["quoteVault"])

    cache_file = cache_dir / f"{cfg['id']}.json"
    with open(cache_file) as f:
        cache_slot = json.load(f).get("slot", 0)

    return pool_data, base_vault_data, quote_vault_data, cache_slot


def vault_balance(vault_data: bytes) -> int:
    """Extract token balance from raw token account data (u64 LE at offset 64)."""
    return int.from_bytes(vault_data[64:72], "little")


def validate_pool_direction(
    pool_config: str,
    test_csv: Path,
    direction: str,
    cache_dir: Path,
    pool_data: bytes = None,
    base_vault_data: bytes = None,
    quote_vault_data: bytes = None,
    show_legacy: bool = False,
) -> SuiteResult:
    """Run the Python quoter against a test CSV and return results.

    If raw account data is provided, use it directly. Otherwise load from cache.
    If show_legacy is True, also compute legacy quotes and print per-point comparison.
    """
    config_path = POOL_DIR / pool_config
    if pool_data is not None:
        params = decrypt_pool_params(pool_data)
        base_bal = vault_balance(base_vault_data)
        quote_bal = vault_balance(quote_vault_data)
    else:
        pool_info, _ = load_pool_from_config(config_path, cache_dir)
        params = pool_info.params
        base_bal = get_token_balance_from_cache(cache_dir, pool_info.base_vault)
        quote_bal = get_token_balance_from_cache(cache_dir, pool_info.quote_vault)

    is_b2q = direction == "b2q"
    passed = failed = skipped = 0
    failures: list[FailureInfo] = []

    with open(test_csv) as f:
        for row in csv.DictReader(f):
            inp = int(row["input"])
            exp = int(row["expected"])
            if exp == 0:
                skipped += 1
                continue
            try:
                got = get_quote(
                    params, base_bal, quote_bal, inp, params.price_q48, is_base_to_quote=is_b2q
                )
            except Exception:
                got = -1
            if show_legacy:
                try:
                    legacy = get_quote(
                        params,
                        base_bal,
                        quote_bal,
                        inp,
                        params.price_q48,
                        is_base_to_quote=is_b2q,
                        legacy=True,
                    )
                except Exception:
                    legacy = -1
                diff_pct = f"{(exp - legacy) / legacy:+.4%}" if legacy > 0 else "n/a"
                print(
                    f"      in={inp:>14,}  out={exp:>14,}  legacy={legacy:>14,}  delta={diff_pct}"
                )
            if abs(got - exp) <= 1:
                passed += 1
            else:
                failures.append(FailureInfo(inp, exp, got, got - exp))
                failed += 1

    name = f"{Path(pool_config).stem.replace('pool_config_', '').replace('pool_config', 'db3s')}_{direction}"
    return SuiteResult(name, passed, failed, skipped, failures)


def save_regression_snapshot(
    pool_name: str,
    config_file: str,
    direction: str,
    input_amount: int,
    expected: int,
    pool_data: bytes,
    base_vault_data: bytes,
    quote_vault_data: bytes,
    cache_slot: int,
):
    """Save a failing test case as a self-contained regression snapshot."""
    REGRESSION_DIR.mkdir(parents=True, exist_ok=True)
    snap = {
        "pool_name": pool_name,
        "config_file": config_file,
        "direction": direction,
        "input_amount": input_amount,
        "expected_output": expected,
        "cache_slot": cache_slot,
        "pool_data": base64.b64encode(pool_data).decode(),
        "base_vault_data": base64.b64encode(base_vault_data).decode(),
        "quote_vault_data": base64.b64encode(quote_vault_data).decode(),
    }
    fname = f"{pool_name}_{direction}_{input_amount}.json"
    path = REGRESSION_DIR / fname
    with open(path, "w") as f:
        json.dump(snap, f, indent=2)
    print(f"    Saved regression snapshot: {path}")
    return path


def replay_regressions(verbose: bool = False) -> tuple[int, int]:
    """Replay all saved Humidifi regression snapshots. Returns (passed, failed)."""
    if not REGRESSION_DIR.exists():
        print("No regression directory found.")
        return 0, 0

    files = sorted(REGRESSION_DIR.glob("*.json"))
    if not files:
        print("No regression snapshots found.")
        return 0, 0

    print(f"Replaying {len(files)} Humidifi regression snapshots...")
    passed = 0
    failed = 0

    for path in files:
        with open(path) as f:
            snap = json.load(f)

        pool_data = base64.b64decode(snap["pool_data"])
        base_vault_data = base64.b64decode(snap["base_vault_data"])
        quote_vault_data = base64.b64decode(snap["quote_vault_data"])
        inp = snap["input_amount"]
        expected = snap["expected_output"]
        direction = snap["direction"]
        name = snap["pool_name"]
        is_b2q = direction == "b2q"

        try:
            params = decrypt_pool_params(pool_data)
            base_bal = vault_balance(base_vault_data)
            quote_bal = vault_balance(quote_vault_data)
            got = get_quote(
                params, base_bal, quote_bal, inp, params.price_q48, is_base_to_quote=is_b2q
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
            if verbose:
                try:
                    params = decrypt_pool_params(pool_data)
                    base_bal = vault_balance(base_vault_data)
                    quote_bal = vault_balance(quote_vault_data)
                    get_quote(
                        params,
                        base_bal,
                        quote_bal,
                        inp,
                        params.price_q48,
                        is_base_to_quote=is_b2q,
                        debug=True,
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
    min_amount: int,
    max_amount: int,
    cache_dir: Path,
    no_stop: bool = False,
    show_legacy: bool = False,
    use_jupiter: bool = True,
) -> tuple[int, int, list[SuiteResult]]:
    """Run one full iteration: refetch + simulate + validate all pools.

    Returns (total_passed, total_failed, failed_suite_results).
    """
    tmp_b2q = Path("/tmp/soak_humi_b2q.csv")
    tmp_q2b_input = Path("/tmp/soak_humi_q2b_input.csv")
    tmp_q2b = Path("/tmp/soak_humi_q2b.csv")
    tmp_b2q_test = Path("/tmp/soak_humi_b2q_test.csv")
    tmp_q2b_test = Path("/tmp/soak_humi_q2b_test.csv")

    total_passed = 0
    total_failed = 0
    failed_suites: list[SuiteResult] = []

    for pool in pools:
        name = pool["name"]
        cfg = load_pool_config(pool["config_file"])

        print(f"  {name} b2q ", end="", flush=True)
        ok = run_simulator(
            pool["config_file"],
            pool["base_mint"],
            num_points,
            tmp_b2q,
            refetch=True,
            min_amount=min_amount,
            max_amount=max_amount,
        )
        if not ok:
            print("SIM_FAIL")
            total_failed += 1
            failed_suites.append(SuiteResult(f"{name}_b2q", 0, 1, 0, []))
            if not no_stop:
                return total_passed, total_failed, failed_suites
            continue

        try:
            pool_data, base_vault_data, quote_vault_data, cache_slot = load_accounts(cfg, cache_dir)
        except Exception as e:
            print(f"LOAD_FAIL: {e}")
            total_failed += 1
            failed_suites.append(SuiteResult(f"{name}_b2q", 0, 1, 0, []))
            if not no_stop:
                return total_passed, total_failed, failed_suites
            continue

        non_zero = sim_csv_to_test_csv(tmp_b2q, tmp_b2q_test)
        result = validate_pool_direction(
            pool["config_file"],
            tmp_b2q_test,
            "b2q",
            cache_dir,
            pool_data=pool_data,
            base_vault_data=base_vault_data,
            quote_vault_data=quote_vault_data,
            show_legacy=show_legacy,
        )
        total_passed += result.passed
        total_failed += result.failed
        status = "OK" if result.failed == 0 else "FAIL"
        print(f"{result.passed}/{result.passed + result.failed} {status}")

        if result.failed > 0:
            failed_suites.append(result)
            for f in result.failures[:3]:
                pct = f"({f.diff / f.expected:+.6%})" if f.expected else ""
                print(
                    f"    input={f.input_amt}  expected={f.expected}  got={f.got}  diff={f.diff:+d} {pct}"
                )
            first = result.failures[0]
            save_regression_snapshot(
                name,
                pool["config_file"],
                "b2q",
                first.input_amt,
                first.expected,
                pool_data,
                base_vault_data,
                quote_vault_data,
                cache_slot,
            )
            if not no_stop:
                return total_passed, total_failed, failed_suites
            continue

        usable = b2q_outputs_to_q2b_input_csv(tmp_b2q, tmp_q2b_input)
        if usable == 0:
            print(f"  {name} q2b skip (no B2Q outputs)")
            continue

        print(f"  {name} q2b ", end="", flush=True)
        ok = run_simulator(
            pool["config_file"],
            pool["quote_mint"],
            0,
            tmp_q2b,
            refetch=False,
            input_csv=tmp_q2b_input,
        )
        if not ok:
            print("SIM_FAIL")
            total_failed += 1
            failed_suites.append(SuiteResult(f"{name}_q2b", 0, 1, 0, []))
            if not no_stop:
                return total_passed, total_failed, failed_suites
            continue

        sim_csv_to_test_csv(tmp_q2b, tmp_q2b_test)
        result = validate_pool_direction(
            pool["config_file"],
            tmp_q2b_test,
            "q2b",
            cache_dir,
            pool_data=pool_data,
            base_vault_data=base_vault_data,
            quote_vault_data=quote_vault_data,
            show_legacy=show_legacy,
        )
        total_passed += result.passed
        total_failed += result.failed
        status = "OK" if result.failed == 0 else "FAIL"
        print(f"{result.passed}/{result.passed + result.failed} {status}")

        if result.failed > 0:
            failed_suites.append(result)
            for f in result.failures[:3]:
                pct = f"({f.diff / f.expected:+.6%})" if f.expected else ""
                print(
                    f"    input={f.input_amt}  expected={f.expected}  got={f.got}  diff={f.diff:+d} {pct}"
                )
            first = result.failures[0]
            save_regression_snapshot(
                name,
                pool["config_file"],
                "q2b",
                first.input_amt,
                first.expected,
                pool_data,
                base_vault_data,
                quote_vault_data,
                cache_slot,
            )
            if not no_stop:
                return total_passed, total_failed, failed_suites
            continue

    return total_passed, total_failed, failed_suites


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
        "--min-amount", type=int, default=10_000_000, help="Min B2Q input (default: 10M)"
    )
    ap.add_argument(
        "--max-amount", type=int, default=100_000_000_000, help="Max B2Q input (default: 100B)"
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
    ap.add_argument("--legacy", action="store_true", help="Show per-point legacy quote comparison")
    args = ap.parse_args()

    if args.replay:
        passed, failed = replay_regressions(verbose=args.verbose)
        sys.exit(1 if failed > 0 else 0)

    all_pools = discover_pools()
    if args.pool:
        filters = [f.strip().lower() for f in args.pool.split(",")]
        pools = [p for p in all_pools if any(f in p["name"].lower() for f in filters)]
    else:
        pools = all_pools

    if not pools:
        print("No pools matched filter")
        sys.exit(1)

    pool_names = ", ".join(p["name"] for p in pools)
    stop_mode = "no-stop" if args.no_stop else "fail-fast"
    print(
        f"Humidifi soak test: {args.iterations} iterations, {len(pools)} pools ({pool_names}), "
        f"{args.points} points, {stop_mode}"
    )
    print()

    cumulative_passed = 0
    cumulative_failed = 0

    for i in range(1, args.iterations + 1):
        print(f"--- Iteration {i}/{args.iterations} ---")
        t0 = time.time()

        passed, failed, failed_suites = run_iteration(
            pools,
            args.points,
            args.min_amount,
            args.max_amount,
            args.cache_dir,
            no_stop=args.no_stop,
            show_legacy=args.legacy,
        )
        elapsed = time.time() - t0
        cumulative_passed += passed
        cumulative_failed += failed

        print(f"  -> {passed} passed, {failed} failed ({elapsed:.1f}s)")

        if failed > 0 and not args.no_stop:
            print(f"\nABORT: failures in iteration {i}")
            for s in failed_suites:
                print(f"  {s.name}: {s.failed} failed")
                for f in s.failures[:5]:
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
