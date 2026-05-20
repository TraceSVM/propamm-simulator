#!/usr/bin/env python3
"""Compare Python quoter debug trace against on-chain trace_value.py output.

Automatically finds where the Python quoter diverges from on-chain computation
by matching intermediate values between the two traces.

Usage:
    python3 compare_traces.py <trace_json> <output_value> \\
        --config <pool_config.json> --input <amount> --direction <b2q|q2b> \\
        [--cache-dir account_cache] [--depth 512]

Example:
    python3 compare_traces.py traces/trace_SV2EYYJy_cpi2_b2q_amt10000000.json 849833 \\
        --config test_fixtures/solfiv2_pool_65ZH.json --input 10000000 --direction b2q
"""

import argparse
import json
import re
import subprocess
import sys

from quoter import full_quote, load_account_data


def run_trace_value(trace_json, output_value, depth=512):
    """Run trace_value.py and capture output."""
    cmd = [
        sys.executable,
        "scripts/tools/trace_value.py",
        trace_json,
        str(output_value),
        "--llm",
        "--depth",
        str(depth),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        print(f"trace_value.py failed: {result.stderr}", file=sys.stderr)
        return None
    return result.stdout


def parse_trace_output(text):
    """Parse trace_value.py --llm output.

    Returns:
        inputs: dict of name -> value (account reads and instruction params)
        steps: list of (name, value, expression) tuples
        all_values: set of all integer values appearing in the trace
    """
    inputs = {}
    steps = []
    all_values = set()

    for m in re.finditer(r"\[(?:INSTR|MEM|CONST)\]\s+(\S+)\s+=\s+(\S+)\s+@", text):
        name = m.group(1)
        val_str = m.group(2)
        try:
            val = int(val_str, 0)
        except ValueError:
            continue
        inputs[name] = val
        all_values.add(val)

    for line in text.split("\n"):
        m = re.match(r"\s+(t\d+|result)\s+=\s+(.+?)\s+#\s+=>\s+(\S+)", line)
        if m:
            name = m.group(1)
            expr = m.group(2).strip()
            val_str = m.group(3)
            try:
                val = int(val_str, 0)
            except ValueError:
                continue
            steps.append((name, val, expr))
            all_values.add(val)

    return inputs, steps, all_values


def run_python_quoter(config_file, input_amount, direction, cache_dir):
    """Run the Python quoter with debug tracing."""
    with open(config_file) as f:
        pool = json.load(f)

    pool_data = load_account_data(f"{cache_dir}/{pool['id']}.json")
    oracle_data = load_account_data(f"{cache_dir}/{pool['oracle']}.json")
    vault_a_data = load_account_data(f"{cache_dir}/{pool['vaultA']}.json")
    vault_b_data = load_account_data(f"{cache_dir}/{pool['vaultB']}.json")
    orderbook_data = load_account_data(f"{cache_dir}/{pool['orderbook']}.json")

    with open(f"{cache_dir}/{pool['id']}.json") as f:
        cache_meta = json.load(f)
    cache_slot = cache_meta.get("slot", 0)

    output, debug_trace = full_quote(
        pool_data,
        oracle_data,
        orderbook_data,
        vault_a_data,
        vault_b_data,
        cache_slot,
        input_amount,
        direction,
        debug=True,
    )
    return output, debug_trace


def find_in_trace(value, all_values, steps, tolerance=0):
    """Find a value in the trace. Returns list of (name, expr, exact) tuples."""
    matches = []
    if value in all_values:
        for name, val, expr in steps:
            if val == value:
                matches.append((name, expr, True))
    if not matches and tolerance > 0:
        for name, val, expr in steps:
            if abs(val - value) <= tolerance:
                matches.append((name, expr, False))
    return matches


def compare(debug_trace, trace_inputs, trace_steps, trace_all_values, expected_output):
    """Compare Python debug trace against on-chain trace."""

    value_to_steps = {}
    for name, val, expr in trace_steps:
        value_to_steps.setdefault(val, []).append(name)
    for name, val in trace_inputs.items():
        value_to_steps.setdefault(val, []).append(f"INPUT:{name}")

    print("\n" + "=" * 100)
    print("COMPARISON: Python quoter vs on-chain trace")
    print("=" * 100)

    print(f"\n{'Status':<8} {'Python Variable':<28} {'Python Value':>20}  {'On-chain Match'}")
    print("-" * 100)

    last_match = None
    first_miss = None

    for name, value in debug_trace:
        if isinstance(value, (list, tuple, bool)):
            val_str = str(value)
            if len(val_str) > 40:
                val_str = val_str[:40] + "..."
            print(f"  {'SKIP':<6} {name:<28} {val_str:>20}")
            continue

        if not isinstance(value, int):
            continue

        if abs(value) > 2**32:
            val_str = f"0x{value & ((1 << 64) - 1):x}"
        else:
            val_str = str(value)

        matches = find_in_trace(value, trace_all_values, trace_steps, tolerance=2)

        input_matches = []
        for iname, ival in trace_inputs.items():
            if ival == value:
                input_matches.append(iname)
            elif abs(ival - value) <= 2:
                input_matches.append(f"{iname}[~{ival - value:+d}]")

        all_match_names = []
        exact = True
        for mname, mexpr, mexact in matches:
            all_match_names.append(mname)
            if not mexact:
                exact = False
        for im in input_matches:
            all_match_names.append(im)

        if all_match_names:
            match_str = ", ".join(all_match_names[:5])
            if len(all_match_names) > 5:
                match_str += f" (+{len(all_match_names) - 5} more)"
            status = "OK" if exact else "CLOSE"
            if exact:
                last_match = name
        else:
            match_str = "*** NOT FOUND ***"
            status = "MISS"
            if first_miss is None:
                first_miss = name

        print(f"  {status:<6} {name:<28} {val_str:>20}  {match_str}")

    print("-" * 100)

    python_output = None
    for name, value in debug_trace:
        if name == "output":
            python_output = value
            break

    print(f"\n  Python output:   {python_output}")
    print(f"  Expected output: {expected_output}")
    if python_output is not None:
        diff = python_output - expected_output
        pct = diff / expected_output * 100 if expected_output else 0
        print(f"  Difference:      {diff} ({pct:+.6f}%)")

    if first_miss:
        print(f"\n  First divergence: '{first_miss}' (value not found in on-chain trace)")
        if last_match:
            print(f"  Last match before divergence: '{last_match}'")
    elif python_output == expected_output:
        print("\n  PERFECT MATCH")
    else:
        print("\n  All intermediates found in trace but final output differs.")
        print("  This suggests a rounding or formula order difference.")

    return python_output == expected_output


def main():
    parser = argparse.ArgumentParser(description="Compare Python quoter against on-chain trace")
    parser.add_argument("trace_json", help="Trace JSON file from simulator")
    parser.add_argument("output_value", type=int, help="Expected output from simulator")
    parser.add_argument("--config", required=True, help="Pool config JSON")
    parser.add_argument("--input", type=int, required=True, help="Input amount")
    parser.add_argument("--direction", choices=["b2q", "q2b"], required=True)
    parser.add_argument("--cache-dir", default="account_cache")
    parser.add_argument("--depth", type=int, default=512, help="trace_value.py depth")
    args = parser.parse_args()

    print(f"Running trace_value.py on {args.trace_json} for value {args.output_value}...")
    trace_text = run_trace_value(args.trace_json, args.output_value, args.depth)
    if not trace_text:
        sys.exit(1)

    trace_inputs, trace_steps, trace_all_values = parse_trace_output(trace_text)
    print(
        f"  Parsed {len(trace_inputs)} inputs, {len(trace_steps)} computation steps, "
        f"{len(trace_all_values)} unique values"
    )

    print(f"\nRunning Python quoter: input={args.input} direction={args.direction}...")
    python_output, debug_trace = run_python_quoter(
        args.config, args.input, args.direction, args.cache_dir
    )
    print(f"  Python output: {python_output} (expected: {args.output_value})")

    match = compare(debug_trace, trace_inputs, trace_steps, trace_all_values, args.output_value)

    if not match:
        print("\n" + "=" * 100)
        print("ON-CHAIN TRACE (last 30 steps):")
        print("=" * 100)
        for name, val, expr in trace_steps[-30:]:
            if val > 2**32:
                val_str = f"0x{val & ((1 << 64) - 1):x}"
            else:
                val_str = str(val)
            print(f"  {name:<12} = {expr:<50} # => {val_str}")

    sys.exit(0 if match else 1)


if __name__ == "__main__":
    main()
