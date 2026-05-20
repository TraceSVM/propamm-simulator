#!/usr/bin/env python3
"""Match debug output hex values against execution trace values.

Usage:
    python3 trace_debug_matcher.py <trace.json> <debug_output.txt> [--tolerance N]

Extracts hex and decimal values from the Python quoter debug output and searches
for them (exact + fuzzy) in the semantic trace JSON. Reports which debug values
appear in the trace and which don't, helping identify where computation diverges.
"""

import argparse
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path


@dataclass
class DebugValue:
    """A value extracted from debug output."""

    label: str
    value: int
    hex_str: str
    line_num: int
    line_text: str


@dataclass
class TraceMatch:
    """A match between a debug value and a trace definition."""

    debug_val: DebugValue
    trace_value: int
    diff: int
    exec_seq: int
    pc: int
    seq: int
    match_type: str


U64_MAX = (1 << 64) - 1


def _add_value(
    values: list,
    seen_vals: set,
    label: str,
    val: int,
    hex_str: str,
    line_num: int,
    line_text: str,
) -> None:
    """Add a value (and its u64 two's complement variant) to the list."""
    if val <= 1 or val >= (1 << 128):
        return
    key = (val, label)
    if key not in seen_vals:
        seen_vals.add(key)
        values.append(
            DebugValue(
                label=label,
                value=val,
                hex_str=hex_str,
                line_num=line_num,
                line_text=line_text,
            )
        )


def extract_debug_values(debug_text: str) -> list[DebugValue]:
    """Extract hex and numeric values from debug output lines.

    Also generates u64 two's complement variants so that negative Python values
    (e.g. -0xabc) match their on-chain u64 representation (0xfffffffffffff544)
    and vice versa.
    """
    values = []
    seen_vals = set()

    for line_num, line in enumerate(debug_text.splitlines(), 1):
        if not any(c in line for c in ["0x", "hex("]):
            continue

        stripped = line.strip()

        for m in re.finditer(r"-?0x([0-9a-fA-F]+)", line):
            full_match = m.group(0)
            hex_str = m.group(1)
            is_negative = full_match.startswith("-")
            val = int(hex_str, 16)

            if is_negative:
                val = -val

            prefix = line[: m.start()].rstrip().rstrip(":(=,")
            label = prefix.split(":")[-1].strip().strip("([{")
            if not label:
                label = f"line_{line_num}"

            if val > 0:
                _add_value(values, seen_vals, label, val, hex_str, line_num, stripped)
                if val > (1 << 63):
                    neg_val = (1 << 64) - val
                    if neg_val > 1:
                        _add_value(
                            values,
                            seen_vals,
                            f"{label}_neg",
                            neg_val,
                            f"{neg_val:x}",
                            line_num,
                            stripped,
                        )
            elif val < 0:
                u64_val = val & U64_MAX
                _add_value(
                    values,
                    seen_vals,
                    label,
                    u64_val,
                    f"{u64_val:x}",
                    line_num,
                    stripped,
                )
                abs_val = abs(val)
                _add_value(
                    values,
                    seen_vals,
                    f"{label}_abs",
                    abs_val,
                    f"{abs_val:x}",
                    line_num,
                    stripped,
                )

    return values


def load_trace_values(trace_path: Path) -> dict[int, list[dict]]:
    """Load all values from trace definitions into a lookup dict.

    Returns: {value: [{exec_seq, pc, seq, key}, ...]}
    """
    with open(trace_path) as f:
        data = json.load(f)

    value_map: dict[int, list[dict]] = defaultdict(list)

    defs = data.get("dataflow_analysis", {}).get("definitions", {})
    for key, d in defs.items():
        if "value" not in d:
            continue
        val = d["value"]
        def_id = d.get("def_id", {})
        entry = {
            "exec_seq": def_id.get("exec_seq", 0),
            "pc": def_id.get("pc", 0),
            "seq": def_id.get("seq", 0),
            "key": key,
        }
        value_map[val].append(entry)

    stores = data.get("dataflow_analysis", {}).get("memory_stores", {})
    for addr, events in stores.items():
        for ev in events:
            val = ev.get("value")
            if val is None:
                continue
            entry = {
                "exec_seq": ev.get("exec_seq", 0),
                "pc": ev.get("pc") or 0,
                "seq": ev.get("store_def", {}).get("seq", 0),
                "key": f"mem@{addr}",
            }
            value_map[val].append(entry)

    return value_map


def find_close_matches(
    debug_val: int,
    trace_values: dict[int, list[dict]],
    tolerance: int,
) -> list[tuple[int, list[dict]]]:
    """Find trace values within tolerance of debug_val."""
    matches = []
    for tv, entries in trace_values.items():
        diff = abs(tv - debug_val)
        if 0 < diff <= tolerance:
            matches.append((tv, entries))
    return matches


def find_hex_substring_matches(
    hex_str: str,
    trace_values: dict[int, list[dict]],
    min_hex_len: int = 6,
) -> list[tuple[int, list[dict], str]]:
    """Find trace values whose hex representation contains the debug hex as substring or vice versa."""
    if len(hex_str) < min_hex_len:
        return []

    matches = []
    hex_lower = hex_str.lower()

    for tv, entries in trace_values.items():
        tv_hex = f"{tv:x}"
        if hex_lower in tv_hex and hex_lower != tv_hex:
            matches.append((tv, entries, "debug⊂trace"))
        elif tv_hex in hex_lower and hex_lower != tv_hex and len(tv_hex) >= min_hex_len:
            matches.append((tv, entries, "trace⊂debug"))
    return matches


def match_values(
    debug_values: list[DebugValue],
    trace_values: dict[int, list[dict]],
    tolerance: int = 16,
) -> tuple[list[TraceMatch], list[DebugValue]]:
    """Match debug values against trace values.

    Returns: (matches, unmatched_debug_values)
    """
    all_matches = []
    unmatched = []

    for dv in debug_values:
        found = False

        if dv.value in trace_values:
            entries = trace_values[dv.value]
            best = max(entries, key=lambda e: e["exec_seq"])
            all_matches.append(
                TraceMatch(
                    debug_val=dv,
                    trace_value=dv.value,
                    diff=0,
                    exec_seq=best["exec_seq"],
                    pc=best["pc"],
                    seq=best["seq"],
                    match_type="exact",
                )
            )
            found = True

        if not found:
            close = find_close_matches(dv.value, trace_values, tolerance)
            if close:
                close.sort(key=lambda x: abs(x[0] - dv.value))
                tv, entries = close[0]
                best = max(entries, key=lambda e: e["exec_seq"])
                all_matches.append(
                    TraceMatch(
                        debug_val=dv,
                        trace_value=tv,
                        diff=tv - dv.value,
                        exec_seq=best["exec_seq"],
                        pc=best["pc"],
                        seq=best["seq"],
                        match_type=f"close(±{abs(tv - dv.value)})",
                    )
                )
                found = True

        if not found:
            sub_matches = find_hex_substring_matches(dv.hex_str, trace_values)
            if sub_matches:
                sub_matches.sort(key=lambda x: abs(x[0] - dv.value))
                tv, entries, direction = sub_matches[0]
                best = max(entries, key=lambda e: e["exec_seq"])
                all_matches.append(
                    TraceMatch(
                        debug_val=dv,
                        trace_value=tv,
                        diff=tv - dv.value,
                        exec_seq=best["exec_seq"],
                        pc=best["pc"],
                        seq=best["seq"],
                        match_type=f"hex_substr({direction})",
                    )
                )
                found = True

        if not found:
            unmatched.append(dv)

    return all_matches, unmatched


def print_results(
    matches: list[TraceMatch],
    unmatched: list[DebugValue],
) -> None:
    """Print formatted match results."""
    matches.sort(key=lambda m: m.debug_val.line_num)

    print("=" * 100)
    print("MATCHED VALUES (debug value → trace location)")
    print("=" * 100)
    for m in matches:
        dv = m.debug_val
        status = "✓" if m.match_type == "exact" else "≈"
        print(
            f"  {status} [{dv.label:30s}] 0x{dv.hex_str:>20s} → "
            f"trace@seq={m.exec_seq:>6d} pc={m.pc:>6d}  "
            f"{m.match_type}"
        )
        if m.diff != 0:
            print(f"    trace_val=0x{m.trace_value:x}, diff={m.diff:+d}")

    if unmatched:
        print()
        print("=" * 100)
        print(f"UNMATCHED VALUES ({len(unmatched)} debug values not found in trace)")
        print("=" * 100)
        for dv in unmatched:
            print(f"  ✗ [{dv.label:30s}] 0x{dv.hex_str:>20s}  (line {dv.line_num})")
            print(f"    {dv.line_text[:120]}")

    print()
    print("=" * 100)
    n_exact = sum(1 for m in matches if m.match_type == "exact")
    n_close = sum(1 for m in matches if m.match_type.startswith("close"))
    n_substr = sum(1 for m in matches if m.match_type.startswith("hex_substr"))
    print(
        f"SUMMARY: {n_exact} exact, {n_close} close, {n_substr} hex_substr, "
        f"{len(unmatched)} unmatched  (total debug values: {len(matches) + len(unmatched)})"
    )
    print("=" * 100)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("trace", type=Path, help="Path to semantic trace JSON")
    ap.add_argument("debug_output", type=Path, help="Path to debug output text file")
    ap.add_argument(
        "--tolerance",
        type=int,
        default=16,
        help="Max absolute difference for 'close' matches (default: 16)",
    )
    args = ap.parse_args()

    print(f"Loading debug output from {args.debug_output}...")
    debug_text = args.debug_output.read_text()
    debug_values = extract_debug_values(debug_text)
    print(f"  Extracted {len(debug_values)} unique values")

    print(f"Loading trace from {args.trace}...")
    trace_values = load_trace_values(args.trace)
    print(f"  Indexed {len(trace_values)} unique trace values")
    print()

    matches, unmatched = match_values(debug_values, trace_values, args.tolerance)
    print_results(matches, unmatched)


if __name__ == "__main__":
    main()
