#!/usr/bin/env python3
"""GoonFi V2 soak test — iterative validation of LiteSVM simulation vs Python quoter.

Usage:
    python3 scripts/goonfi/soak_test.py                  # 10 iterations, all pools
    python3 scripts/goonfi/soak_test.py -n 50            # 50 iterations
    python3 scripts/goonfi/soak_test.py --pool wsol_usdt # single pool
    python3 scripts/goonfi/soak_test.py --replay         # replay regressions
    python3 scripts/goonfi/soak_test.py --no-stop        # continue past failures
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
from quoter import (
    decode_market_params,
    decode_oracle_params,
    get_quote,
    get_vault_balance,
)

RPC_URL = os.environ.get("RPC_URL", "https://api.mainnet-beta.solana.com")
POOL_DIR = Path(__file__).resolve().parent.parent.parent / "pools" / "goonfi_v2"
TEST_DIR = Path(__file__).resolve().parent.parent.parent / "test_fixtures"
CACHE_DIR = Path(__file__).resolve().parent.parent.parent / "account_cache"
REGRESSION_DIR = TEST_DIR / "regressions_goonfi"
SIMULATOR_DIR = Path(__file__).resolve().parent.parent.parent

POOLS = [
    {
        "name": "usdt_usdc_EEUN",
        "config": "EEUNhHsRoUVgJUFpkupmdF4v7uLUw1zhYLp7u9s8zFqG.json",
        "mint_a": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 100_000,
        "a2b_max": 1_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "sol_usdc_GMCJ",
        "config": "GMCJvYGf5Ex2ARiMquaBDqU6iKM8uiEQkB8jCnoNfHpC.json",
        "mint_a": "So11111111111111111111111111111111111111112",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 1_000_000,
        "a2b_max": 10_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "eth_usdc_5mHT",
        "config": "5mHTXRU1bgBDo9vUoHKkCidbFRc2mLHSgTTdQyZBjMfg.json",
        "mint_a": "7vfCXTUXx5WJV5JADk17DUJ4ksgau7utNKj4b963voxs",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 100_000,
        "a2b_max": 1_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "98sm_usdc_8TDB",
        "config": "8TDBxPXyGvxcaoHZoY5D4X2vePuhMYekKpTEhEhaQX5b.json",
        "mint_a": "98sMhvDwXj1RQi5c5Mndm3vPe9cBqPrbLaufMXFNMh5g",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 100_000,
        "a2b_max": 1_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "cbbtc_usdc_8Txr",
        "config": "8TxrtAxqA5PA2Y1d2pxzCz9SoDhjrBcYqNAQKVv6p443.json",
        "mint_a": "cbbtcf3aa214zXHbiAZQwf4122FBYbraNdFqgw4iMij",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 100_000,
        "a2b_max": 1_000_000_000,
        "b2a_min": 100_000_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "2zmm_usdc_41D2",
        "config": "41D2v9b7XJYremti4iGZ36U9fR3ZhmeJpvjarLP62XqG.json",
        "mint_a": "2zMMhcVQEXDtdE6vsFS7S7D5oUodfJHE8vd1gnBouauv",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 100_000,
        "a2b_max": 1_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "usdt_jusd_En8T",
        "config": "En8TnhTxJ525KawkZxC2rweSPrYmE1VUB3Ny4p9TMikF.json",
        "mint_a": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
        "mint_b": "JuprjznTrTSp2UFa3ZBUFgwdAmtZCq4MQCwysN55USD",
        "a2b_min": 100_000,
        "a2b_max": 1_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "jusd_usdc_2U5S",
        "config": "2U5S52n2L9Rr8vjDiEFRmHo5iQjJQg9zAgJ5nY1aWXK1.json",
        "mint_a": "JuprjznTrTSp2UFa3ZBUFgwdAmtZCq4MQCwysN55USD",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 100_000,
        "a2b_max": 1_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "6p6x_usdc_Daop",
        "config": "Daopjqyt5qZZ111x7MDbWbxtf72cdNEUnCECzZ7hVpbp.json",
        "mint_a": "6p6xgHyF7AeE6TZkSmFsko444wqoP15icUSqi2jfGiPN",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 100_000,
        "a2b_max": 1_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "a7bd_usdc_HBDa",
        "config": "HBDaV4ndLuVe6qK1vGCXReon4B1DJKa9UrbqP8cVqywx.json",
        "mint_a": "A7bdiYdS5GjqGFtxf17ppRHtDKPkkRqbKtR27dxvQXaS",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 100_000,
        "a2b_max": 1_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "sol_usdt_4rJg",
        "config": "4rJggoVMajEUtipev1XhSMjESYk8Zibz6CDHPtUe1mem.json",
        "mint_a": "So11111111111111111111111111111111111111112",
        "mint_b": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
        "a2b_min": 1_000_000,
        "a2b_max": 10_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "jlp_jusd_Cvwh",
        "config": "Cvwhi9ryMNjUUKgjjrzzocVFtDLZCBX9NpAgVCXjiqiM.json",
        "mint_a": "27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4",
        "mint_b": "JuprjznTrTSp2UFa3ZBUFgwdAmtZCq4MQCwysN55USD",
        "a2b_min": 100_000,
        "a2b_max": 1_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "gbbe_usdc_TcMg",
        "config": "TcMgpxh6SLph4DZNchtSp63KXK115g5Xo9vQ76kwbAZ.json",
        "mint_a": "GbbesPbaYh5uiAZSYNXTc7w9jty1rpg3P9L4JeN4LkKc",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 100_000,
        "a2b_max": 1_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "chip_usdc_HzDv",
        "config": "HzDvPKffZCzRXRQQW4MNaHjrrctiZeqfkyD927JUYv8q.json",
        "mint_a": "chipCAT7vi5CZtbZsn9z7iMPXvFwyAnKz3QFu8XVuHm",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 100_000,
        "a2b_max": 1_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
    {
        "name": "6eft_usdc_4sew",
        "config": "4sewpY37mKe5b2SRbhYNehQvme1uow2pNnSQqBqSjqX2.json",
        "mint_a": "6eftxVbSAunVEoxUWdGhPdxg5UdsJ8Wkwy5w5YFuxouw",
        "mint_b": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "a2b_min": 100_000,
        "a2b_max": 1_000_000_000,
        "b2a_min": 100_000,
        "b2a_max": 1_000_000_000,
    },
]


@dataclass
class FailureInfo:
    input_amt: int
    expected: int
    got: int
    diff: int


def load_account_from_cache(cache_dir: Path, pubkey: str) -> bytes:
    cache_file = cache_dir / f"{pubkey}.json"
    with open(cache_file) as f:
        cached = json.load(f)
    return base64.b64decode(cached["data"])


def load_pool_config(config_file: str) -> dict:
    path = POOL_DIR / config_file
    with open(path) as f:
        return json.load(f)


def read_sim_csv(csv_path: Path, min_amt: int, max_amt: int) -> list[tuple[int, int]]:
    """Read simulator output CSV, filter to [min_amt, max_amt]."""
    pairs = []
    with open(csv_path) as f:
        for row in csv.DictReader(f):
            inp = int(row["input_amount"])
            out = int(row["output_amount"])
            if min_amt <= inp <= max_amt:
                pairs.append((inp, out))
    return pairs


def run_simulator(
    config_file: str,
    input_mint: str,
    num_points: int,
    output_csv: Path,
    refetch: bool = False,
    min_amount: int = 10_000_000,
    max_amount: int = 100_000_000_000,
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
        "goonfi",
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
        "Connection refused",
        "timed out",
    ]

    for attempt in range(retries + 1):
        result = subprocess.run(cmd, capture_output=True, text=True, cwd=str(SIMULATOR_DIR))
        if result.returncode == 0:
            return True

        stderr = result.stderr + result.stdout
        if any(e in stderr for e in transient_errors) and attempt < retries:
            time.sleep(2)
            continue

        print(f"  SIMULATOR FAILED (exit {result.returncode}):", flush=True)
        for line in stderr.strip().split("\n")[-3:]:
            print(f"    {line}")
        return False

    return False


def validate_direction(
    market_data: bytes,
    oracle_data: bytes,
    vault_a_balance: int,
    direction: str,
    sim_pairs: list[tuple[int, int]],
    clock_slot: int = 0,
    use_jupiter: bool = True,
) -> tuple[int, int, FailureInfo | None]:
    """Validate simulator output against Python quoter."""
    market_params = decode_market_params(market_data)
    oracle_params = decode_oracle_params(oracle_data)
    is_a2b = direction == "a2b"

    passed = 0
    failed = 0
    first_failure = None

    for inp, expected in sim_pairs:
        if expected == 0:
            continue
        try:
            got = get_quote(
                market_params,
                oracle_params,
                inp,
                is_a_to_b=is_a2b,
                vault_a_balance=vault_a_balance,
                clock_slot=clock_slot,
            )
        except Exception:
            got = -1

        if abs(got - expected) <= 1:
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
    market_data: bytes,
    oracle_data: bytes,
    vault_a_data: bytes,
    vault_a_balance: int,
    clock_slot: int,
    use_jupiter: bool = True,
):
    import struct as _st

    _slot_a = _st.unpack_from("<Q", market_data, 0x20)[0]
    _slot_b = _st.unpack_from("<Q", market_data, 0x28)[0]
    if clock_slot < _slot_a or clock_slot < _slot_b:
        print(
            f"    SKIP regression (race condition: clock={clock_slot} slot_a={_slot_a} slot_b={_slot_b})"
        )
        return

    REGRESSION_DIR.mkdir(parents=True, exist_ok=True)
    snap = {
        "pool_name": pool_name,
        "config_file": config_file,
        "direction": direction,
        "input_amount": input_amount,
        "expected_output": expected,
        "vault_a_balance": vault_a_balance,
        "clock_slot": clock_slot,
        "use_jupiter": use_jupiter,
        "market_data": base64.b64encode(market_data).decode(),
        "oracle_data": base64.b64encode(oracle_data).decode(),
        "vault_a_data": base64.b64encode(vault_a_data).decode(),
    }
    import hashlib as _hl

    state_hash = _hl.sha256(market_data + clock_slot.to_bytes(8, "little")).hexdigest()[:8]
    fname = f"{pool_name}_{direction}_{input_amount}_{state_hash}.json"
    path = REGRESSION_DIR / fname
    with open(path, "w") as f:
        json.dump(snap, f, indent=2)
    print(f"    Saved regression: {fname}")


def replay_regressions(verbose: bool = False) -> tuple[int, int]:
    """Replay all saved regression snapshots."""
    files = sorted(REGRESSION_DIR.glob("*.json"))
    if not files:
        print("No regression snapshots found.")
        return 0, 0

    passed = 0
    failed = 0

    for path in files:
        with open(path) as f:
            snap = json.load(f)

        market_data = base64.b64decode(snap["market_data"])
        oracle_data = base64.b64decode(snap.get("oracle_data", ""))
        vault_a_balance = snap["vault_a_balance"]
        clock_slot = snap.get("clock_slot", 0)
        inp = snap["input_amount"]
        expected = snap["expected_output"]
        direction = snap["direction"]
        name = snap["pool_name"]

        use_jupiter = snap.get("use_jupiter", False)
        market_params = decode_market_params(market_data)
        oracle_params = decode_oracle_params(oracle_data) if oracle_data else None
        if oracle_params is None:
            failed += 1
            print(f"  SKIP {name} {direction} input={inp} (no oracle data)")
            continue

        try:
            got = get_quote(
                market_params,
                oracle_params,
                inp,
                is_a_to_b=(direction == "a2b"),
                vault_a_balance=vault_a_balance,
                clock_slot=clock_slot,
            )
        except Exception:
            got = -1

        if got == expected:
            passed += 1
            if verbose:
                print(f"  PASS {name} {direction} input={inp}")
        else:
            failed += 1
            print(
                f"  FAIL {name} {direction} input={inp} expected={expected} got={got} diff={got - expected:+d}"
            )

    total = passed + failed
    print(f"\nRegression replay: {passed}/{total} passed")
    return passed, failed


def _log_amounts(lo: int, hi: int, n: int) -> list[int]:
    if n <= 0 or lo <= 0 or hi < lo:
        return []
    if n == 1 or hi == lo:
        return [lo]
    ratio = (hi / lo) ** (1 / (n - 1))
    return [max(1, int(lo * (ratio**i))) for i in range(n)]


def compute_pool_spreads(
    pool: dict,
    num_points: int,
    cache_dir: Path,
    use_jupiter: bool = True,
    refetch: bool = False,
) -> dict:
    """Compute round-trip spread (bps) for each direction.

    For each input amount: quote in→out, then quote out→back in the input mint.
    spread_bps = (input - back) / input * 10000.
    """
    import tempfile

    name = pool["name"]
    cfg = load_pool_config(pool["config"])
    pool_id = cfg["id"]
    vault_a_id = cfg["vaultA"]
    oracle_id = cfg.get("eventAuthority", "")

    if refetch:
        tmp = Path(tempfile.mktemp(suffix=f"_{name}_refetch.csv"))
        try:
            run_simulator(
                pool["config"],
                pool["mint_a"],
                1,
                tmp,
                refetch=True,
                min_amount=pool["a2b_min"],
                max_amount=pool["a2b_min"],
            )
        finally:
            tmp.unlink(missing_ok=True)

    market_data = load_account_from_cache(cache_dir, pool_id)
    oracle_data = load_account_from_cache(cache_dir, oracle_id)
    vault_a_data = load_account_from_cache(cache_dir, vault_a_id)
    vault_a_balance = get_vault_balance(vault_a_data)
    with open(cache_dir / f"{pool_id}.json") as f:
        clock_slot = json.load(f).get("slot", 0)

    market_params = decode_market_params(market_data)
    oracle_params = decode_oracle_params(oracle_data)

    def round_trip_bps(input_amount: int, is_a2b: bool) -> float | None:
        if input_amount <= 0:
            return None
        try:
            mid = get_quote(
                market_params,
                oracle_params,
                input_amount,
                is_a_to_b=is_a2b,
                vault_a_balance=vault_a_balance,
                clock_slot=clock_slot,
            )
            if mid <= 0:
                return None
            back = get_quote(
                market_params,
                oracle_params,
                mid,
                is_a_to_b=not is_a2b,
                vault_a_balance=vault_a_balance,
                clock_slot=clock_slot,
            )
        except Exception:
            return None
        if back <= 0:
            return None
        return (input_amount - back) * 10000.0 / input_amount

    out: dict[str, list[float]] = {"a2b": [], "b2a": []}
    for amt in _log_amounts(pool["a2b_min"], pool["a2b_max"], num_points):
        s = round_trip_bps(amt, is_a2b=True)
        if s is not None:
            out["a2b"].append(s)
    for amt in _log_amounts(pool["b2a_min"], pool["b2a_max"], num_points):
        s = round_trip_bps(amt, is_a2b=False)
        if s is not None:
            out["b2a"].append(s)
    return out


def print_spread_report(
    pools: list[dict],
    num_points: int,
    cache_dir: Path,
    use_jupiter: bool = True,
    refetch: bool = False,
):
    header = f"{'Pool':<22} {'Dir':<4} {'N':>4} {'Min(bps)':>10} {'Avg(bps)':>10} {'Max(bps)':>10}"
    print(header)
    print("-" * len(header))
    all_vals: list[float] = []
    for pool in pools:
        try:
            spreads = compute_pool_spreads(pool, num_points, cache_dir, use_jupiter, refetch)
        except Exception as e:
            print(f"{pool['name']:<22} ERROR: {e}")
            continue
        for direction in ("a2b", "b2a"):
            vals = spreads[direction]
            if not vals:
                print(f"{pool['name']:<22} {direction:<4} {0:>4}  (no valid quotes)")
                continue
            all_vals.extend(vals)
            print(
                f"{pool['name']:<22} {direction:<4} {len(vals):>4} "
                f"{min(vals):>10.2f} {sum(vals) / len(vals):>10.2f} {max(vals):>10.2f}"
            )
    if all_vals:
        print("-" * len(header))
        print(
            f"{'OVERALL':<22} {'-':<4} {len(all_vals):>4} "
            f"{min(all_vals):>10.2f} {sum(all_vals) / len(all_vals):>10.2f} {max(all_vals):>10.2f}"
        )


def _run_single_pool(pool, num_points, cache_dir):
    """Run a single pool (both directions). Returns (passed, failed, failed_infos)."""
    import tempfile

    name = pool["name"]
    cfg = load_pool_config(pool["config"])
    pool_id = cfg["id"]
    vault_a_id = cfg["vaultA"]
    oracle_id = cfg.get("eventAuthority", "")

    tmp_a2b = Path(tempfile.mktemp(suffix=f"_{name}_a2b.csv"))
    tmp_b2a = Path(tempfile.mktemp(suffix=f"_{name}_b2a.csv"))

    passed = 0
    failed = 0
    failed_infos = []

    try:
        ok = run_simulator(
            pool["config"],
            pool["mint_a"],
            num_points,
            tmp_a2b,
            refetch=True,
            min_amount=pool["a2b_min"],
            max_amount=pool["a2b_max"],
        )
        if not ok:
            return 0, num_points * 2, []

        market_data = load_account_from_cache(cache_dir, pool_id)
        oracle_data = load_account_from_cache(cache_dir, oracle_id)
        vault_a_data = load_account_from_cache(cache_dir, vault_a_id)
        vault_a_balance = get_vault_balance(vault_a_data)
        import json as _json

        with open(cache_dir / f"{pool_id}.json") as _f:
            _rpc_slot = _json.load(_f).get("slot", 0)

        a2b_pairs = read_sim_csv(tmp_a2b, pool["a2b_min"], pool["a2b_max"])
        p, f, ff = validate_direction(
            market_data,
            oracle_data,
            vault_a_balance,
            "a2b",
            a2b_pairs,
            clock_slot=_rpc_slot,
        )
        passed += p
        failed += f
        if f > 0:
            save_regression_snapshot(
                name,
                pool["config"],
                "a2b",
                ff.input_amt,
                ff.expected,
                market_data,
                oracle_data,
                vault_a_data,
                vault_a_balance,
                _rpc_slot,
            )
            failed_infos.append((name, "a2b", ff))
            return passed, failed, failed_infos

        ok = run_simulator(
            pool["config"],
            pool["mint_b"],
            num_points,
            tmp_b2a,
            refetch=False,
            min_amount=pool["b2a_min"],
            max_amount=pool["b2a_max"],
        )
        if not ok:
            return passed, failed + num_points, failed_infos

        b2a_pairs = read_sim_csv(tmp_b2a, pool["b2a_min"], pool["b2a_max"])
        p, f, ff = validate_direction(
            market_data,
            oracle_data,
            vault_a_balance,
            "b2a",
            b2a_pairs,
            clock_slot=_rpc_slot,
        )
        passed += p
        failed += f
        if f > 0:
            save_regression_snapshot(
                name,
                pool["config"],
                "b2a",
                ff.input_amt,
                ff.expected,
                market_data,
                oracle_data,
                vault_a_data,
                vault_a_balance,
                _rpc_slot,
            )
            failed_infos.append((name, "b2a", ff))
    finally:
        tmp_a2b.unlink(missing_ok=True)
        tmp_b2a.unlink(missing_ok=True)

    return passed, failed, failed_infos


def run_iteration(
    pools: list[dict],
    num_points: int,
    cache_dir: Path,
    no_stop: bool = False,
    parallel: bool = False,
    use_jupiter: bool = True,
) -> tuple[int, int, list]:
    if parallel:
        from concurrent.futures import ThreadPoolExecutor, as_completed

        total_passed = 0
        total_failed = 0
        failed_infos = []
        with ThreadPoolExecutor(max_workers=min(6, len(pools))) as ex:
            futures = {
                ex.submit(_run_single_pool, pool, num_points, cache_dir, use_jupiter): pool
                for pool in pools
            }
            for fut in as_completed(futures):
                pool = futures[fut]
                p, f, fi = fut.result()
                total_passed += p
                total_failed += f
                if f == 0:
                    status = f"PASS ({p})"
                elif fi:
                    status = f"FAIL ({p}/{p + f}) {fi[0][2].diff:+d}"
                else:
                    status = f"FAIL ({p}/{p + f}) simulator error"
                print(f"  {pool['name']}: {status}")
                if fi:
                    failed_infos.extend(fi)
                    if not no_stop:
                        for other in futures:
                            other.cancel()
                        return total_passed, total_failed, failed_infos
        return total_passed, total_failed, failed_infos

    tmp_a2b = Path("/tmp/soak_goonfi_a2b.csv")
    tmp_b2a = Path("/tmp/soak_goonfi_b2a.csv")

    total_passed = 0
    total_failed = 0
    failed_infos = []

    for pool in pools:
        name = pool["name"]
        cfg = load_pool_config(pool["config"])
        pool_id = cfg["id"]
        vault_a_id = cfg["vaultA"]

        print(f"  {name} a2b ", end="", flush=True)
        ok = run_simulator(
            pool["config"],
            pool["mint_a"],
            num_points,
            tmp_a2b,
            refetch=True,
            min_amount=pool["a2b_min"],
            max_amount=pool["a2b_max"],
        )
        if not ok:
            total_failed += num_points
            print("SKIP (simulator failed)")
            continue

        oracle_id = cfg.get("eventAuthority", "")
        market_data = load_account_from_cache(cache_dir, pool_id)
        oracle_data = load_account_from_cache(cache_dir, oracle_id)
        vault_a_data = load_account_from_cache(cache_dir, vault_a_id)
        vault_a_balance = get_vault_balance(vault_a_data)
        import json as _json

        with open(cache_dir / f"{pool_id}.json") as _f:
            _rpc_slot = _json.load(_f).get("slot", 0)

        a2b_pairs = read_sim_csv(tmp_a2b, pool["a2b_min"], pool["a2b_max"])
        passed, failed, first_fail = validate_direction(
            market_data,
            oracle_data,
            vault_a_balance,
            "a2b",
            a2b_pairs,
            clock_slot=_rpc_slot,
        )
        total_passed += passed
        total_failed += failed

        if failed > 0:
            print(
                f"FAIL ({passed}/{passed + failed}) first_fail: in={first_fail.input_amt} "
                f"exp={first_fail.expected} got={first_fail.got} diff={first_fail.diff:+d}"
            )
            save_regression_snapshot(
                name,
                pool["config"],
                "a2b",
                first_fail.input_amt,
                first_fail.expected,
                market_data,
                oracle_data,
                vault_a_data,
                vault_a_balance,
                _rpc_slot,
            )
            failed_infos.append((name, "a2b", first_fail))
            if not no_stop:
                return total_passed, total_failed, failed_infos
        else:
            print(f"PASS ({passed})")

        print(f"  {name} b2a ", end="", flush=True)
        ok = run_simulator(
            pool["config"],
            pool["mint_b"],
            num_points,
            tmp_b2a,
            refetch=False,
            min_amount=pool["b2a_min"],
            max_amount=pool["b2a_max"],
        )
        if not ok:
            total_failed += num_points
            print("SKIP (simulator failed)")
            continue

        b2a_pairs = read_sim_csv(tmp_b2a, pool["b2a_min"], pool["b2a_max"])
        passed, failed, first_fail = validate_direction(
            market_data,
            oracle_data,
            vault_a_balance,
            "b2a",
            b2a_pairs,
            clock_slot=_rpc_slot,
        )
        total_passed += passed
        total_failed += failed

        if failed > 0:
            print(
                f"FAIL ({passed}/{passed + failed}) first_fail: in={first_fail.input_amt} "
                f"exp={first_fail.expected} got={first_fail.got} diff={first_fail.diff:+d}"
            )
            save_regression_snapshot(
                name,
                pool["config"],
                "b2a",
                first_fail.input_amt,
                first_fail.expected,
                market_data,
                oracle_data,
                vault_a_data,
                vault_a_balance,
                _rpc_slot,
            )
            failed_infos.append((name, "b2a", first_fail))
            if not no_stop:
                return total_passed, total_failed, failed_infos
        else:
            print(f"PASS ({passed})")

    return total_passed, total_failed, failed_infos


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-n", "--iterations", type=int, default=10)
    ap.add_argument("--pool", type=str, help="Filter pools (substring match)")
    ap.add_argument("--points", type=int, default=100, help="Test points per direction")
    ap.add_argument("--delay", type=float, default=1.0, help="Delay between iterations")
    ap.add_argument("--cache-dir", type=Path, default=CACHE_DIR)
    ap.add_argument("--no-stop", action="store_true", help="Continue past failures")
    ap.add_argument("--replay", action="store_true", help="Replay saved regressions")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--parallel", action="store_true", help="Run pools in parallel (6 workers)")
    ap.add_argument(
        "--spread",
        action="store_true",
        help="Report round-trip spreads (min/max/avg bps) per pool/direction instead of validating",
    )
    ap.add_argument(
        "--spread-refetch",
        action="store_true",
        help="Refetch each pool from RPC before computing spreads (default: use cached state)",
    )
    args = ap.parse_args()
    args.jupiter = True
    if args.replay:
        passed, failed = replay_regressions(verbose=args.verbose)
        sys.exit(1 if failed > 0 else 0)

    pools = POOLS
    if args.pool:
        filters = [f.strip().lower() for f in args.pool.split(",")]
        pools = [p for p in pools if any(f in p["name"].lower() for f in filters)]

    if not pools:
        print("No pools matched filter.")
        sys.exit(1)

    if args.spread:
        print(
            f"GoonFi V2 spread report: {len(pools)} pools, {args.points} points/dir"
            f"{' (jupiter)' if args.jupiter else ''}"
            f"{' (refetch)' if args.spread_refetch else ' (cached)'}"
        )
        print()
        print_spread_report(
            pools,
            args.points,
            args.cache_dir,
            use_jupiter=args.jupiter,
            refetch=args.spread_refetch,
        )
        return

    print(
        f"GoonFi V2 soak test: {len(pools)} pools, {args.iterations} iterations, {args.points} points/dir"
    )
    print(f"Pools: {', '.join(p['name'] for p in pools)}")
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
            parallel=args.parallel,
            use_jupiter=args.jupiter,
        )
        elapsed = time.time() - t0
        cumulative_passed += passed
        cumulative_failed += failed

        print(f"  -> {passed} passed, {failed} failed ({elapsed:.1f}s)")

        if failed > 0 and not args.no_stop:
            print(f"\nABORT: failures in iteration {i}")
            sys.exit(1)

        if i < args.iterations:
            time.sleep(args.delay)

    print()
    if cumulative_failed > 0:
        print(f"DONE with failures: {cumulative_passed} passed, {cumulative_failed} FAILED")
        sys.exit(1)

    print(f"ALL PASSED: {cumulative_passed} total across {args.iterations} iterations")


if __name__ == "__main__":
    main()
