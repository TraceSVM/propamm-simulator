#!/usr/bin/env python3
"""
Recursive value tracer for binary execution traces.
Traces back through execution history to find how values were computed.

Uses exec_seq for strict instruction ordering and explicit operand information
for accurate dataflow tracking (no lossy reconstruction).

Usage:
  python3 trace_value.py trace.json <value>                    # Trace a value
  python3 trace_value.py trace.json <value> --depth N          # Set max depth
  python3 trace_value.py trace.json <value> --no-verify        # Skip verification
  python3 trace_value.py trace.json <value> --binary prog.so   # DTA++ control deps
  python3 trace_value.py trace.json <value> -n 2               # Trace 3rd occurrence

Options:
  --depth N             Max trace depth (default: 1024)
  --no-verify           Skip verification step
  --binary <prog.so>    Enable DTA++ control dependency analysis (Kang et al. 2011)
  --show-cond           Show condition-only computation steps (hidden by default)
  -n N, --occurrence N  Select which occurrence to trace (0-indexed)

Output format:
  INPUTS    - Leaf values: [MEM] memory, [PARAM] parameter, [CONST] constant, [IN] unknown
  INTERMEDIATES - Values truncated by depth limit: [TRUNC]
  COMPUTATION   - Step-by-step pseudocode
  VERIFICATION  - Re-executes pseudocode and confirms results match (u64 overflow)
"""

import json
import sys

sys.setrecursionlimit(10000)


def load(path):
    with open(path) as f:
        return json.load(f)


def fmt(v):
    if v is None:
        return "?"
    if v > 0xFFFFFFFF:
        return hex(v)
    return str(v)


class Tracer:
    def __init__(self, trace, debug=False):
        self.debug = debug
        self.cfg = None
        self.insts = trace["functions"]["unknown"]["instructions"]
        self.defs = trace.get("dataflow_analysis", {}).get("definitions", {})
        self.memory_stores = trace.get("dataflow_analysis", {}).get("memory_stores", {})

        self._defs_by_value = {}
        for k, d in self.defs.items():
            v = d.get("value")
            if v is not None:
                origin = d.get("origin", {})
                otype = origin.get("type", "")
                if otype in ("Computed", "MemoryLoad", "RegisterCopy"):
                    if v not in self._defs_by_value:
                        self._defs_by_value[v] = []
                    self._defs_by_value[v].append((d["def_id"]["exec_seq"], d))

        self.insts_by_seq = {}
        self.seq_to_idx = {}
        for i, inst in enumerate(self.insts):
            exec_seq = inst.get("exec_seq", i)
            self.insts_by_seq[exec_seq] = inst
            self.seq_to_idx[exec_seq] = i
            inst["_idx"] = i

        self.producers = {}
        for inst in self.insts:
            exec_seq = inst.get("exec_seq", inst.get("_idx", 0))
            for c in inst.get("register_changes", []):
                if c["register"] == 11:
                    continue
                if c["value_before"] == c["value_after"]:
                    continue
                v = c["value_after"]
                if v not in self.producers:
                    self.producers[v] = []
                self.producers[v].append((exec_seq, c["register"], inst))

        self.pc_to_seq = {}
        for inst in self.insts:
            pc = inst["pc"]
            exec_seq = inst.get("exec_seq", inst.get("_idx", 0))
            if pc not in self.pc_to_seq:
                self.pc_to_seq[pc] = []
            self.pc_to_seq[pc].append(exec_seq)

        self.pc_val_to_defs = {}
        for key, d in self.defs.items():
            def_id = d.get("def_id", {})
            pc = def_id.get("pc")
            val = d.get("value")
            exec_seq = def_id.get("exec_seq", def_id.get("seq", 0))
            if pc is not None and val is not None:
                k = (pc, val)
                if k not in self.pc_val_to_defs:
                    self.pc_val_to_defs[k] = []
                self.pc_val_to_defs[k].append((exec_seq, d))
        for k in self.pc_val_to_defs:
            self.pc_val_to_defs[k].sort(key=lambda x: x[0])

        self.reg_producers = {}
        for inst in self.insts:
            exec_seq = inst.get("exec_seq", inst.get("_idx", 0))
            for c in inst.get("register_changes", []):
                reg = c["register"]
                if reg == 11:
                    continue
                if c["value_before"] == c["value_after"]:
                    continue
                if reg not in self.reg_producers:
                    self.reg_producers[reg] = []
                self.reg_producers[reg].append((exec_seq, c["value_after"], inst))

        self.account_ranges = []
        for acct in trace.get("input_accounts", []):
            data_start = acct.get("data_start", acct.get("vm_data_addr", 0))
            data_len = acct.get("data_len", 0)
            if data_start and data_len:
                self.account_ranges.append((data_start, data_start + data_len, acct))
        self.account_ranges.sort(key=lambda x: x[0])

        self.ix_data_start = None
        self.ix_data_len = 0
        ix_len_candidates = []
        for d in self.defs.values():
            orig = d.get("origin", {})
            if orig.get("type") == "MemoryLoad" and orig.get("size") == 8:
                addr = orig.get("address", 0)
                val = d.get("value", 0)
                if 0x400000000 <= addr < 0x500000000 and 1 <= val <= 2000:
                    es = d.get("def_id", {}).get("exec_seq", 0)
                    ix_len_candidates.append((addr, val, es))
        all_load_addrs = set()
        for d in self.defs.values():
            orig = d.get("origin", {})
            if orig.get("type") == "MemoryLoad":
                all_load_addrs.add(orig.get("address", 0))
        ix_len_candidates.sort(key=lambda x: x[0], reverse=True)
        for addr, val, es in ix_len_candidates:
            ix_start = addr + 8
            if ix_start in all_load_addrs or (ix_start + 1) in all_load_addrs:
                self.ix_data_start = ix_start
                self.ix_data_len = val
                break

        self.memcpy_calls = []
        for inst in self.insts:
            if "sol_memcpy" in inst.get("mnemonic", ""):
                es = inst.get("exec_seq", inst.get("_idx", 0))
                dst = self._get_reg_value_at(1, es)
                src = self._get_reg_value_at(2, es)
                ln = self._get_reg_value_at(3, es)
                if dst and src and ln and ln < 100000:
                    self.memcpy_calls.append((es, dst, src, ln))
        self.memcpy_calls.sort(key=lambda x: x[0])

        self.loop_bodies = set()
        self.loop_ranges = []
        self._build_loop_index()

    def _build_loop_index(self):
        """Identify loops by finding CONTIGUOUS PC ranges that repeat together.

        A loop body is a group of consecutive PCs that all appear the same
        number of times (within ±10%). This distinguishes actual loop bodies
        from reusable helper functions called from multiple contexts.

        For each loop, we record which exec_seq ranges correspond to
        individual iterations so trace_edges can skip loop internals.
        """
        from collections import Counter

        pc_counts = Counter()
        for inst in self.insts:
            pc_counts[inst.get("pc", 0)] += 1

        sorted_pcs = sorted(pc_counts.keys())
        loop_pc_ranges = []
        i = 0
        while i < len(sorted_pcs):
            pc = sorted_pcs[i]
            count = pc_counts[pc]
            if count < 128:
                i += 1
                continue
            start_pc = pc
            end_pc = pc
            j = i + 1
            while j < len(sorted_pcs):
                next_pc = sorted_pcs[j]
                next_count = pc_counts[next_pc]
                if next_pc != end_pc + 1 or abs(next_count - count) > count * 0.2:
                    break
                end_pc = next_pc
                j += 1
            if end_pc - start_pc >= 20:
                loop_pc_ranges.append((start_pc, end_pc, count))
            i = j

        if not loop_pc_ranges:
            return

        for start_pc, end_pc, _ in loop_pc_ranges:
            for pc in range(start_pc, end_pc + 1):
                self.loop_bodies.add(pc)

        self._exec_seq_in_loop = set()
        self._exec_seq_to_loop_pc_range = {}
        for inst in self.insts:
            pc = inst.get("pc", 0)
            if pc in self.loop_bodies:
                es = inst.get("exec_seq", 0)
                self._exec_seq_in_loop.add(es)
                for start_pc, end_pc, _ in loop_pc_ranges:
                    if start_pc <= pc <= end_pc:
                        self._exec_seq_to_loop_pc_range[es] = (start_pc, end_pc)
                        break

        runs = []
        in_run = False
        run_start = 0
        run_pc_range = None
        prev_es = -2
        for inst in self.insts:
            es = inst.get("exec_seq", 0)
            pc_range = self._exec_seq_to_loop_pc_range.get(es)
            if pc_range is not None and (not in_run or pc_range == run_pc_range):
                if not in_run:
                    run_start = es
                    run_pc_range = pc_range
                    in_run = True
                prev_es = es
            else:
                if in_run:
                    runs.append((run_start, prev_es))
                    in_run = False
                if pc_range is not None:
                    run_start = es
                    run_pc_range = pc_range
                    in_run = True
                    prev_es = es
        if in_run:
            runs.append((run_start, prev_es))
        self.loop_ranges = runs

    def _find_loop_range(self, exec_seq):
        """If exec_seq is inside a loop, return (start_es, end_es). Else None."""
        if not hasattr(self, "_exec_seq_in_loop"):
            return None
        if exec_seq not in self._exec_seq_in_loop:
            return None
        for start, end in self.loop_ranges:
            if start <= exec_seq <= end:
                return (start, end)
        return None

    ACCOUNT_HEADER_SIZE = 96
    MAX_PERMITTED_DATA_INCREASE = 10240

    def lookup_account(self, mem_addr):
        """Look up which account a memory address belongs to.

        Returns (pubkey_short, offset_in_data, acct_dict) or None.
        Checks instruction data region first, then account header/data/padding.
        """
        if mem_addr is None:
            return None
        if (
            self.ix_data_start
            and self.ix_data_start <= mem_addr < self.ix_data_start + self.ix_data_len
        ):
            offset = mem_addr - self.ix_data_start
            return ("ix_data", offset, {"pubkey": "ix_data", "_is_ix_data": True})
        best_match = None
        best_size = float("inf")
        for data_start, data_end, acct in self.account_ranges:
            header_start = data_start - self.ACCOUNT_HEADER_SIZE
            if header_start <= mem_addr < data_end:
                size = data_end - data_start
                if size < best_size:
                    best_size = size
                    offset = mem_addr - data_start
                    pubkey = acct.get("pubkey", "")
                    short = pubkey[:8] if len(pubkey) > 8 else pubkey
                    best_match = (short, offset, acct)
        if best_match:
            return best_match
        for data_start, data_end, acct in self.account_ranges:
            padded_end = data_end + self.MAX_PERMITTED_DATA_INCREASE
            if data_end <= mem_addr < padded_end:
                offset = mem_addr - data_start
                pubkey = acct.get("pubkey", "")
                short = pubkey[:8] if len(pubkey) > 8 else pubkey
                return (short, offset, acct)
        return None

    def resolve_memcpy_source(self, addr, before_exec_seq):
        """Resolve an address through memcpy chains to find the original source.

        Returns the source address (possibly in account data region 0x400...)
        after following all memcpy chains, or None if no memcpy covers this address.
        """
        current_addr = addr
        for _ in range(10):
            found = False
            for es, dst, src, ln in reversed(self.memcpy_calls):
                if es >= before_exec_seq:
                    continue
                if dst <= current_addr < dst + ln:
                    offset = current_addr - dst
                    current_addr = src + offset
                    before_exec_seq = es
                    found = True
                    break
            if not found:
                break
        if current_addr != addr:
            return current_addr
        return None

    def _get_def_by_pc_seq(self, pc, seq, exec_seq=None):
        """Look up a definition by its (pc, seq) or (pc, seq, exec_seq) triple."""
        if exec_seq is not None:
            key = f"{pc}:{seq}@{exec_seq}"
            if key in self.defs:
                return self.defs[key]
        key = f"{pc}:{seq}"
        return self.defs.get(key)

    def _find_overlapping_store(self, load_addr, load_val, before_exec_seq):
        """Find an overlapping store that explains a misaligned memory load.

        When a u32 read at address A has no direct store_def, it may be
        reading bytes from a u64 store at address A-N (where 0 < N < 8).
        This method searches memory_stores for such overlapping writes and
        verifies the byte extraction matches the loaded value.

        Returns a store_def-like dict {exec_seq, pc, seq} or None.
        """

        if not self.memory_stores:
            return None
        for delta in range(8):
            store_addr = load_addr - delta
            key = str(store_addr)
            if key not in self.memory_stores:
                continue
            for entry in reversed(self.memory_stores[key]):
                st_addr = entry["address"]
                st_size = entry.get("size", 8)
                st_exec = entry["exec_seq"]
                st_val = entry.get("value", 0)
                if st_addr <= load_addr < st_addr + st_size and st_exec < before_exec_seq:
                    byte_off = load_addr - st_addr
                    st_bytes = (
                        st_val.to_bytes(st_size, "little")
                        if st_val >= 0
                        else (st_val & ((1 << (st_size * 8)) - 1)).to_bytes(st_size, "little")
                    )
                    for load_size in (4, 8):
                        if byte_off + load_size <= st_size:
                            extracted = int.from_bytes(
                                st_bytes[byte_off : byte_off + load_size], "little"
                            )
                            if extracted == (load_val & ((1 << (load_size * 8)) - 1)):
                                sd = entry.get("store_def") or entry.get("value_def", {})
                                if sd and sd.get("pc") is not None:
                                    if self.debug:
                                        print(
                                            f"  [misalign] load@0x{load_addr:x}={load_val} from store@0x{st_addr:x}+{st_size}={st_val} byte_off={byte_off}"
                                        )
                                    return sd
        return None

    def _find_split_store_half(self, addr, expected_val, size, before_exec_seq):
        """Find a u32 store at addr whose lower bits match expected_val."""
        key = str(addr)
        if key not in self.memory_stores:
            return None
        mask = (1 << (size * 8)) - 1
        for entry in reversed(self.memory_stores[key]):
            if entry["exec_seq"] >= before_exec_seq:
                continue
            st_size = entry.get("size", 8)
            if st_size != size:
                continue
            st_val = entry.get("value", 0) & mask
            if st_val == (expected_val & mask):
                sd = entry.get("store_def") or entry.get("value_def", {})
                if sd and sd.get("pc") is not None:
                    return sd
        return None

    def _get_operand_imm(self, inst):
        """Get immediate operand from explicit field or parse from mnemonic."""
        if "immediate" in inst and inst["immediate"] is not None:
            return inst["immediate"]

        mnem = inst.get("mnemonic", "")
        parts = mnem.replace(",", "").split()
        if len(parts) >= 3:
            last = parts[-1]
            if not last.startswith("r") and not last.startswith("["):
                try:
                    if last.startswith("0x") or last.startswith("-0x"):
                        return int(last, 16)
                    elif last.startswith("0b"):
                        return int(last, 2)
                    else:
                        return int(last)
                except ValueError:
                    pass
        return None

    def _get_operand2_value(self, inst):
        """Get second operand value from explicit operand_2 field."""
        op2 = inst.get("operand_2")
        if op2 and "value" in op2:
            return op2["value"]
        return None

    def _get_operand2_source_def(self, inst):
        """Get second operand source def from explicit operand_2 field."""
        op2 = inst.get("operand_2")
        if op2 and "source_def" in op2:
            return op2["source_def"]
        return None

    def find_producer(self, val, before_exec_seq):
        """Find most recent instruction that produced val, before before_exec_seq.

        Searches both register changes and the definitions dict. When the best
        register-change producer is a non-computation instruction (exit, mov,
        ldx — which merely restore/copy values), a more recent Computed def from
        the definitions dict is preferred since it represents the actual
        computation that produced the value.
        """
        occs = self.producers.get(val, [])
        valid = [(seq, reg, inst) for (seq, reg, inst) in occs if seq < before_exec_seq]
        reg_best = max(valid, key=lambda x: x[0]) if valid else None

        defs_best = None
        if val in self._defs_by_value:
            for es, d in self._defs_by_value[val]:
                if es >= before_exec_seq:
                    continue
                origin = d.get("origin", {})
                if origin.get("type") == "Computed":
                    if defs_best is None or es > defs_best[0]:
                        defs_best = (es, -1, {"_from_defs": True, "_def": d})

        if reg_best and defs_best:
            reg_mnem = ""
            if isinstance(reg_best[2], dict) and not reg_best[2].get("_from_defs"):
                reg_mnem = reg_best[2].get("mnemonic", "").split()[0]
            non_compute = reg_mnem in ("exit", "mov64", "mov32", "ldxdw", "ldxw", "ldxh", "ldxb")
            if non_compute and defs_best[0] > reg_best[0]:
                return defs_best
            return reg_best
        if reg_best:
            return reg_best
        if defs_best:
            return defs_best

        best = None
        if best is None and val < 0x100000000:
            for dval, entries in self._defs_by_value.items():
                if dval is None or dval <= 0xFFFFFFFF:
                    continue
                if (dval & 0xFFFFFFFF) != val:
                    continue
                for es, d in entries:
                    if es >= before_exec_seq:
                        continue
                    if best is None or es > best[0]:
                        best = (es, -1, {"_from_defs": True, "_def": d, "_extract": "lo32"})

        return best

    def trace_edges(self, exec_seq, visited=None, depth=0, max_depth=1024, target_reg=None):
        """Trace computation by following source_def edges exactly.

        No value-based search — follows the precise dataflow edges
        recorded in each instruction's operand source_def fields.
        Returns list of op dicts in computation order (leaves first).

        target_reg: optional register number to track. Used when following
        through exit instructions that change multiple registers — the
        caller specifies which register holds the value being traced.

        Requires trace format with all 12 registers in register_changes
        and callee-saved register defs restored after function return
        (TraceSVM/sbpf commit 9c73baf5+).
        """
        if visited is None:
            visited = {}
        if depth > max_depth:
            return []
        inst = self.insts_by_seq.get(exec_seq)
        if not inst:
            return []

        pc = inst.get("pc", 0)
        for _op in [inst.get("operand_1") or {}, inst.get("operand_2") or {}]:
            _src_es = (_op.get("source_def") or {}).get("exec_seq")
            if _src_es is not None:
                _src_inst = self.insts_by_seq.get(_src_es, {})
                _src_pc = _src_inst.get("pc", -1)
                if _src_pc == pc and _src_es < exec_seq:
                    first_es = exec_seq
                    check_es = _src_es
                    while check_es is not None:
                        ci = self.insts_by_seq.get(check_es, {})
                        if ci.get("pc") != pc:
                            break
                        first_es = check_es
                        next_src = None
                        for _cop in [ci.get("operand_1") or {}, ci.get("operand_2") or {}]:
                            _ces = (_cop.get("source_def") or {}).get("exec_seq")
                            if _ces is not None and self.insts_by_seq.get(_ces, {}).get("pc") == pc:
                                next_src = _ces
                                break
                        check_es = next_src
                    fi = self.insts_by_seq.get(first_es, {})
                    for _fop in [fi.get("operand_1") or {}, fi.get("operand_2") or {}]:
                        _fes = (_fop.get("source_def") or {}).get("exec_seq")
                        if _fes is not None and self.insts_by_seq.get(_fes, {}).get("pc") != pc:
                            return self.trace_edges(_fes, visited, depth + 1, max_depth, target_reg)
                    break

        mnem = inst.get("mnemonic", "")
        op_name = mnem.split()[0] if mnem else ""

        result_val = None
        before_val = None
        dst_reg = None
        if target_reg is not None:
            for rc in inst.get("register_changes", []):
                if rc["register"] == target_reg:
                    result_val = rc["value_after"]
                    before_val = rc["value_before"]
                    dst_reg = rc["register"]
                    break
        else:
            for rc in inst.get("register_changes", []):
                if rc["register"] != 11 and rc["value_before"] != rc["value_after"]:
                    result_val = rc["value_after"]
                    before_val = rc["value_before"]
                    dst_reg = rc["register"]
                    break

        if result_val is None and op_name == "exit":
            r0_val = None
            for rc in inst.get("register_changes", []):
                if rc["register"] == 0:
                    r0_val = rc["value_after"]
                    break
            if r0_val is not None and r0_val not in visited:
                reg_prods = self.reg_producers.get(0, [])
                for es, val, ri in reversed(reg_prods):
                    if es >= exec_seq:
                        continue
                    if val != r0_val:
                        continue
                    ri_mnem = ri.get("mnemonic", "") if isinstance(ri, dict) else ""
                    if ri_mnem.split()[0] == "exit":
                        continue
                    return self.trace_edges(es, visited, depth + 1, max_depth)
            return []

        if result_val is None:
            parts = mnem.replace(",", "").split()
            if len(parts) >= 2 and parts[1].startswith("r"):
                try:
                    dst_reg = int(parts[1][1:])
                except ValueError:
                    return []
                for rc in inst.get("register_changes", []):
                    if rc["register"] == dst_reg:
                        result_val = rc["value_after"]
                        before_val = rc["value_before"]
                        break
            if result_val is None:
                return []

        if result_val in visited:
            return []

        op1 = inst.get("operand_1") or {}
        op2 = inst.get("operand_2") or {}
        op1_src_es = (op1.get("source_def") or {}).get("exec_seq")
        op2_src_es = (op2.get("source_def") or {}).get("exec_seq")
        op2_imm = op2.get("is_immediate", False)
        imm = inst.get("immediate")
        op2_val = op2.get("value")

        if op_name.startswith("ldx"):
            op1_val = op1.get("value")
            mem_addr = (
                ((op1_val + imm) & 0xFFFFFFFFFFFFFFFF)
                if op1_val is not None and imm is not None
                else None
            )
            is_stack = mem_addr is not None and 0x200000000 <= mem_addr < 0x300000000
            acct = self.lookup_account(mem_addr) if mem_addr and not is_stack else None
            if acct:
                short, offset, _ = acct
                visited[result_val] = {
                    "op": "leaf",
                    "result": result_val,
                    "operands": [],
                    "origin": f"acct_{short}_0x{offset:X}",
                    "mem_addr": mem_addr,
                    "exec_seq": exec_seq,
                }
                return [visited[result_val]]
            if is_stack and self.memory_stores:
                stores = self.memory_stores.get(str(mem_addr), [])
                best = None
                for entry in stores if isinstance(stores, list) else []:
                    es = entry.get("exec_seq", 0)
                    if es < exec_seq and (best is None or es > best.get("exec_seq", 0)):
                        best = entry
                if best:
                    store_inst = self.insts_by_seq.get(best.get("exec_seq", 0))
                    if store_inst:
                        sop2 = store_inst.get("operand_2") or {}
                        sop2_es = (sop2.get("source_def") or {}).get("exec_seq")
                        if sop2_es is not None:
                            src_reg = sop2.get("source_reg")
                            return self.trace_edges(
                                sop2_es, visited, depth + 1, max_depth, target_reg=src_reg
                            )
            visited[result_val] = {
                "op": "leaf",
                "result": result_val,
                "operands": [],
                "origin": "memory",
                "mem_addr": mem_addr,
                "exec_seq": exec_seq,
            }
            return [visited[result_val]]

        if op_name == "lddw" or (op_name.startswith("mov") and op2_imm):
            visited[result_val] = {
                "op": "leaf",
                "result": result_val,
                "operands": [],
                "origin": "constant",
                "exec_seq": exec_seq,
            }
            return [visited[result_val]]

        if op_name.startswith("mov") and not op2_imm:
            if op2_src_es is not None:
                return self.trace_edges(op2_src_es, visited, depth + 1, max_depth)
            return []

        if op_name == "exit":
            if op1_src_es is not None:
                return self.trace_edges(op1_src_es, visited, depth + 1, max_depth)
            if dst_reg is not None and result_val is not None:
                reg_prods = self.reg_producers.get(dst_reg, [])
                for es, val, ri in reversed(reg_prods):
                    if es >= exec_seq:
                        continue
                    if val != result_val:
                        continue
                    ri_mnem = ri.get("mnemonic", "") if isinstance(ri, dict) else ""
                    if ri_mnem.split()[0] == "exit":
                        continue
                    return self.trace_edges(es, visited, depth + 1, max_depth)
            visited[result_val] = {
                "op": "leaf",
                "result": result_val,
                "operands": [],
                "origin": "callee_saved",
                "exec_seq": exec_seq,
            }
            return [visited[result_val]]

        op_map = {
            "add64": "add",
            "add32": "add",
            "sub64": "sub",
            "sub32": "sub",
            "mul64": "mul",
            "mul32": "mul",
            "div64": "div",
            "div32": "div",
            "mod64": "mod",
            "mod32": "mod",
            "or64": "or",
            "or32": "or",
            "and64": "and",
            "and32": "and",
            "xor64": "xor",
            "xor32": "xor",
            "lsh64": "lsh",
            "lsh32": "lsh",
            "rsh64": "rsh",
            "rsh32": "rsh",
            "arsh64": "arsh",
            "arsh32": "arsh",
        }
        op_type = op_map.get(op_name)
        if op_type:
            left = before_val
            right = op2_val if op2_val is not None else (imm if imm is not None else 0)
            ops = []
            if op1_src_es is not None and left is not None and left not in visited:
                ops.extend(self.trace_edges(op1_src_es, visited, depth + 1, max_depth))
            if (
                not op2_imm
                and op2_src_es is not None
                and right is not None
                and right not in visited
            ):
                ops.extend(self.trace_edges(op2_src_es, visited, depth + 1, max_depth))
            visited[result_val] = {
                "op": op_type,
                "result": result_val,
                "operands": [left, right],
                "origin": "computed",
                "exec_seq": exec_seq,
                "op2_imm": bool(op2_imm),
            }
            ops.append(visited[result_val])
            ops.extend(self._chase_control_deps(exec_seq, visited, depth, max_depth))
            return ops

        visited[result_val] = {
            "op": "leaf",
            "result": result_val,
            "operands": [],
            "origin": "input",
            "exec_seq": exec_seq,
        }
        return [visited[result_val]]

    def _get_reg_value_at(self, reg, before_exec_seq):
        """Get the value of a register just before a given exec_seq."""
        producers = self.reg_producers.get(reg, [])
        valid = [(seq, val, inst) for seq, val, inst in producers if seq < before_exec_seq]
        if not valid:
            return None
        return max(valid, key=lambda x: x[0])[1]

    def load_binary(self, binary_path):
        """Load an sBPF binary for DTA++ control dependency analysis.

        Builds a static CFG with post-dominator tree (Cooper-Harvey-Kennedy).
        Pre-loads the interpreter and builds branch/memory indices for fast
        control dep analysis.
        """
        import importlib.util as _ilu
        import os as _os

        _dir = _os.path.dirname(_os.path.abspath(__file__))

        _spec = _ilu.spec_from_file_location("sbpf_cfg", _os.path.join(_dir, "sbpf_cfg.py"))
        _mod = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_mod)
        self.cfg = _mod.SbpfCFG(binary_path)

        _spec2 = _ilu.spec_from_file_location("sbpf_interp", _os.path.join(_dir, "sbpf_interp.py"))
        _interp_mod = _ilu.module_from_spec(_spec2)
        _spec2.loader.exec_module(_interp_mod)
        self._InterpState = _interp_mod.InterpState
        self._interpret = _interp_mod.interpret

        import bisect as _bisect

        self._bisect = _bisect
        COND = {
            0x15,
            0x1D,
            0x25,
            0x2D,
            0x35,
            0x3D,
            0x45,
            0x4D,
            0x55,
            0x5D,
            0x65,
            0x6D,
            0x75,
            0x7D,
            0xA5,
            0xAD,
            0xB5,
            0xBD,
            0xC5,
            0xCD,
            0xD5,
            0xDD,
        }
        self._cond_branches = []
        for inst in self.insts:
            if inst.get("opcode", 0) in COND:
                es = inst.get("exec_seq", inst.get("_idx", 0))
                self._cond_branches.append((es, inst))
        self._cond_branches.sort(key=lambda x: x[0])
        self._cond_branch_seqs = [x[0] for x in self._cond_branches]

        self._reg_prod_sorted = {}
        for reg, prods in self.reg_producers.items():
            sorted_prods = sorted(prods, key=lambda x: x[0])
            self._reg_prod_sorted[reg] = (
                [x[0] for x in sorted_prods],
                [x[1] for x in sorted_prods],
            )

        self._mem_snapshot = {}
        all_stores = []
        for entries in self.memory_stores.values():
            all_stores.extend(entries)
        all_stores.sort(key=lambda e: e["exec_seq"])
        for entry in all_stores:
            addr = entry["address"]
            size = entry.get("size", 8)
            val = entry.get("value", 0)
            val_bytes = (val & ((1 << (size * 8)) - 1)).to_bytes(size, "little")
            for i, b in enumerate(val_bytes):
                self._mem_snapshot[addr + i] = b

    def _get_reg_value_fast(self, reg, before_exec_seq):
        """Fast bisect-based register value lookup (requires load_binary)."""
        data = self._reg_prod_sorted.get(reg)
        if not data:
            return 0
        seqs, vals = data
        idx = self._bisect.bisect_left(seqs, before_exec_seq) - 1
        return vals[idx] if idx >= 0 else 0

    def _chase_control_deps(self, exec_seq, visited, depth, max_depth):
        """DTA++ control dependency: concrete alternative path execution.

        For each conditional branch near exec_seq, concretely execute the
        NOT-taken path using a mini sBPF interpreter.  Classify:
          - alt path aborts/panics -> error guard -> SKIP
          - alt path reaches IPDOM with SAME register values -> irrelevant -> SKIP
          - alt path reaches IPDOM with DIFFERENT values -> VALUE-INFLUENCING -> include

        Based on Kang et al. 2011 "DTA++: Dynamic Taint Analysis with
        Targeted Control-Flow Propagation" (NDSS).
        """
        if not self.cfg:
            return []

        scan_start = max(0, exec_seq - 200)
        lo = self._bisect.bisect_left(self._cond_branch_seqs, scan_start)
        hi = self._bisect.bisect_left(self._cond_branch_seqs, exec_seq)

        ops = []
        if not hasattr(self, "_seen_branch_pcs"):
            self._seen_branch_pcs = set()
        seen_pcs = self._seen_branch_pcs
        for idx in range(hi - 1, lo - 1, -1):
            es, inst = self._cond_branches[idx]

            branch_key = ("ctrl", es)
            if branch_key in visited:
                continue

            branch_pc = inst.get("pc", 0)
            if branch_pc in seen_pcs:
                continue
            seen_pcs.add(branch_pc)

            info = self.cfg.get_branch_info(branch_pc)
            if not info:
                continue
            dst_reg, src_reg, cond_str, is_reg_reg = info
            cfg_inst = self.cfg.instructions.get(branch_pc)
            if not cfg_inst:
                continue

            next_inst = self.insts_by_seq.get(es + 1)
            next_pc = next_inst.get("pc", 0) if next_inst else 0
            taken = next_pc == cfg_inst.branch_target()

            alt_pc = self.cfg._next_real_pc(branch_pc) if taken else cfg_inst.branch_target()
            if alt_pc is None:
                continue

            snapshot_regs = [self._get_reg_value_fast(r, es) for r in range(11)]

            snapshot_mem = self._mem_snapshot

            ipdom = self.cfg.get_ipdom(branch_pc)
            stop_pc = ipdom if isinstance(ipdom, int) and ipdom >= 0 else None

            state = self._InterpState(snapshot_regs, snapshot_mem, alt_pc)
            self._interpret(self.cfg, state, stop_pc=stop_pc, max_steps=500)

            if state.halt_reason in (
                "abort",
                "panic",
                "unknown_syscall",
                "call_depth",
                "invalid_pc",
                "div_by_zero",
                "unmapped_read",
            ):
                continue

            actual_regs = [self._get_reg_value_fast(r, exec_seq) for r in range(11)]
            diff_regs = [r for r in range(10) if state.regs[r] != actual_regs[r]]
            if not diff_regs:
                continue

            dst_val = self._get_reg_value_fast(dst_reg, es + 1)
            src_val = self._get_reg_value_fast(src_reg, es + 1) if src_reg is not None else None
            imm_val = None
            if src_reg is None:
                import re as _re

                m = _re.search(r",\s*(-?\d+),", inst.get("mnemonic", ""))
                if m:
                    imm_val = int(m.group(1))

            saved_cfg = self.cfg
            self.cfg = None
            pre_visit = set(visited.keys())
            cond_regs = [dst_reg] + ([src_reg] if src_reg is not None else [])
            for creg in cond_regs:
                cval = self._get_reg_value_fast(creg, es)
                if cval is not None and cval not in visited:
                    reg_prods = self.reg_producers.get(creg, [])
                    prod_es = None
                    for pes, pval, _ in reversed(reg_prods):
                        if pes < es and pval == cval:
                            prod_es = pes
                            break
                    if prod_es is not None:
                        sub_ops = self.trace_edges(prod_es, visited, depth + 1, max_depth)
                        for op in sub_ops:
                            r = op.get("result")
                            if r not in pre_visit:
                                op["for_condition"] = True
                        ops.extend(sub_ops)
            self.cfg = saved_cfg

            alt_vals = {f"r{r}": state.regs[r] for r in diff_regs}
            visited[branch_key] = {
                "op": "branch",
                "result": branch_key,
                "operands": [dst_val, src_val if src_val is not None else imm_val],
                "origin": "control_dep",
                "exec_seq": es,
                "gates_exec_seq": exec_seq,
                "branch_info": {
                    "condition": cond_str,
                    "taken": taken,
                    "pc": branch_pc,
                    "ipdom": ipdom,
                    "dst_reg": dst_reg,
                    "src_reg": src_reg,
                    "alt_halt": state.halt_reason,
                    "alt_steps": state.step_count,
                    "alt_diff_regs": diff_regs,
                    "alt_values": alt_vals,
                },
            }
            ops.append(visited[branch_key])

        return ops


def infer_value_semantics(val, origin, all_ops, account_info=None, mem_addr=None):
    """Infer what a value likely represents based on its magnitude and usage patterns.

    account_info: optional (pubkey_short, offset, acct_dict) from Tracer.lookup_account()
    mem_addr: optional VM address where the value was loaded from
    """
    KNOWN = {
        281474976710656: ("TWO_48", "2^48 fixed-point scale"),
        2621440001: ("DENOM_SF", "(40000 << 16) + 1"),
        40000: ("FEE_BASE", "fee basis points denominator"),
        65536: ("TWO_16", "2^16"),
        4294967296: ("TWO_32", "2^32"),
        1099511627776: ("TWO_40", "2^40"),
    }

    if val in KNOWN:
        return KNOWN[val]

    if val > 0 and (val & (val - 1)) == 0:
        exp = val.bit_length() - 1
        if exp in [8, 16, 24, 32, 40, 48, 56, 64]:
            return (f"TWO_{exp}", f"2^{exp}")

    if origin == "memory":
        if account_info:
            short, offset, acct = account_info
            if acct.get("_is_ix_data"):
                return (f"ix_param_{offset}", f"instruction data byte {offset} ({val})")
            if offset >= 0:
                return (f"acct_{short}_{offset:#x}", f"{short}..+{offset:#x} ({val})")
            else:
                return (f"hdr_{short}_{-offset:#x}", f"{short}..hdr-{-offset:#x} ({val})")
        if mem_addr and mem_addr < 0x100000000:
            return (f"rodata_{val}", f"program constant ({val})")
        elif mem_addr and 0x200000000 <= mem_addr < 0x300000000:
            return (f"stack_{val}", f"stack ({val})")
        elif mem_addr and 0x300000000 <= mem_addr < 0x400000000:
            return (f"heap_{val}", f"heap ({val})")
        elif mem_addr and 0x400000000 <= mem_addr < 0x500000000:
            return (f"input_{val}", f"input buffer ({val})")
        return (f"mem_{val}", f"memory ({val})")

    if val == 0:
        return (None, None)
    elif 1_000_000 <= val <= 1_000_000_000_000:
        if val % 1_000_000 == 0:
            return (f"const_{val // 1_000_000}M", f"constant ({val})")
        return (None, None)
    elif val > 2**40:
        return (None, None)

    return (None, None)


def verify_computation(inputs, steps, target_val, use_u64=True):
    """Execute the traced computation and verify all intermediate results.

    Args:
        inputs: List of (name, val, desc, origin, mem_addr) tuples
        steps: List of (name, op_str, expected_result, comment) tuples
        target_val: Expected final result
        use_u64: If True, truncate results to 64-bit unsigned (matches binary behavior)

    Returns:
        (success: bool, errors: list of str, computed_values: dict)
    """
    U64_MAX = 0xFFFFFFFFFFFFFFFF

    def truncate_u64(val):
        """Truncate to 64-bit unsigned if use_u64 is enabled."""
        if use_u64 and isinstance(val, int):
            return val & U64_MAX
        return val

    def arsh64(val, shift):
        """Arithmetic right shift for 64-bit signed values.

        If the top bit (bit 63) is set, the value is treated as negative,
        and the shift fills with 1s from the left (sign extension).
        """
        val = val & U64_MAX
        if val & (1 << 63):
            signed_val = val - (1 << 64)
            result = signed_val >> shift
            return result & U64_MAX
        else:
            return val >> shift

    context = {}
    for name, val, desc, origin, mem_addr, *_rest in inputs:
        context[name] = truncate_u64(val)

    errors = []
    computed = {}

    def safe_eval_op(op_str, ctx):
        """Safely evaluate an operation string using the context."""

        op_str = op_str.strip()

        if op_str.startswith("(") and op_str.endswith(")"):
            inner = op_str[1:-1].strip()
            return safe_eval_op(inner, ctx)

        def _resolve_operand(s, ctx):
            s = s.strip()
            if s.startswith("(") and s.endswith(")"):
                val, err = safe_eval_op(s[1:-1], ctx)
                return val, err
            if s.startswith("("):
                s = s[1:].strip()
            if s.endswith(")"):
                s = s[:-1].strip()
            if s in ctx:
                return ctx[s], None
            try:
                return (int(s, 0) if s.startswith("0x") else int(s)), None
            except ValueError:
                val, err = safe_eval_op(s, ctx)
                if err is None:
                    return val, None
                return None, f"Unknown operand: {s}"

        def _split_top_level(s, op_sym):
            depth = 0
            for i in range(len(s) - len(op_sym) + 1):
                if s[i] == "(":
                    depth += 1
                elif s[i] == ")":
                    depth -= 1
                elif depth == 0 and s[i : i + len(op_sym)] == op_sym:
                    return s[:i].strip(), s[i + len(op_sym) :].strip()
            return None, None

        for op_sym, op_func in [
            (
                " << ",
                lambda a, b: truncate_u64(a << b) if isinstance(b, int) and 0 <= b <= 64 else None,
            ),
            (
                " >>> ",
                lambda a, b: arsh64(a, b),
            ),
            (" >> ", lambda a, b: a >> b),
            (" // ", lambda a, b: a // b if b != 0 else None),
            (" * ", lambda a, b: truncate_u64(a * b)),
            (" + ", lambda a, b: truncate_u64(a + b)),
            (" - ", lambda a, b: truncate_u64(a - b)),
            (" & ", lambda a, b: a & b),
            (" | ", lambda a, b: a | b),
            (" ^ ", lambda a, b: a ^ b),
        ]:
            if op_sym in op_str:
                left_str, right_str = _split_top_level(op_str, op_sym)
                if left_str is not None:
                    left, err = _resolve_operand(left_str, ctx)
                    if err:
                        continue

                    right, err = _resolve_operand(right_str, ctx)
                    if err:
                        continue

                    result = op_func(left, right)
                    if result is None:
                        return None, "Division by zero"
                    return result, None

        if op_str.startswith("-") and not op_str.startswith("-0x"):
            operand_str = op_str[1:].strip()
            if operand_str in ctx:
                return truncate_u64(-ctx[operand_str]), None
            try:
                val = int(operand_str, 0) if operand_str.startswith("0x") else int(operand_str)
                return truncate_u64(-val), None
            except ValueError:
                return None, f"Unknown operand in negation: {operand_str}"

        if " % " in op_str:
            parts = op_str.split(" % ", 1)
            if len(parts) == 2:
                left_str, right_str = parts[0].strip(), parts[1].strip()
                if left_str in ctx:
                    left = ctx[left_str]
                else:
                    try:
                        left = int(left_str, 0) if left_str.startswith("0x") else int(left_str)
                    except ValueError:
                        return None, f"Unknown operand: {left_str}"
                if right_str in ctx:
                    right = ctx[right_str]
                else:
                    try:
                        right = int(right_str, 0) if right_str.startswith("0x") else int(right_str)
                    except ValueError:
                        return None, f"Unknown operand: {right_str}"
                if right == 0:
                    return None, "Modulo by zero"
                return left % right, None

        if op_str in ctx:
            return ctx[op_str], None
        try:
            return int(op_str, 0) if op_str.startswith("0x") else int(op_str), None
        except ValueError:
            return None, f"Cannot parse operation: {op_str}"

    for name, op_str, expected_result, comment in steps:
        computed_val, err = safe_eval_op(op_str, context)

        if err:
            errors.append(f"Step '{name}': {err}")
            computed[name] = None
            context[name] = truncate_u64(expected_result)
        elif computed_val != expected_result:
            diff = computed_val - expected_result if computed_val is not None else None
            errors.append(
                f"Step '{name}': MISMATCH\n"
                f"    Operation: {op_str}\n"
                f"    Expected:  {fmt(expected_result)}\n"
                f"    Computed:  {fmt(computed_val)}\n"
                f"    Diff:      {diff}"
            )
            computed[name] = computed_val
            context[name] = computed_val
        else:
            computed[name] = computed_val
            context[name] = computed_val

    final_name = "result"
    success = len(errors) == 0

    if final_name in context and final_name in computed:
        if context[final_name] != target_val:
            errors.append(
                f"Final result mismatch:\n"
                f"    Expected target: {fmt(target_val)}\n"
                f"    Computed:        {fmt(context[final_name])}"
            )
            success = False

    return success, errors, computed


def collapse_constant_chains(ops, target_val, visited=None, tracer=None):
    """DEPRECATED — no longer needed with trace_edges() which follows exact dataflow."""
    return ops


def build_formula_output(ops, target_val, verify=True, tracer=None, visited=None, show_cond=False):
    """Build LLM-friendly formula output from structured operation data."""
    if not ops:
        return f"# TRACE RESULT\nTarget: {target_val}\nStatus: No trace data available"

    ops = [od for od in ops if od.get("op") != "branch"]

    val_to_name = {}
    val_to_desc = {}
    used_names = set()
    inputs = []
    steps = []

    def make_unique_name(base_name):
        """Ensure name is unique by adding suffix if needed."""
        if base_name not in used_names:
            used_names.add(base_name)
            return base_name
        i = 1
        while f"{base_name}_{i}" in used_names:
            i += 1
        unique = f"{base_name}_{i}"
        used_names.add(unique)
        return unique

    input_idx = 0
    for op_data in ops:
        if op_data["op"] == "leaf":
            val = op_data["result"]
            if val not in val_to_name:
                origin = op_data.get("origin", "input")
                mem_addr = op_data.get("mem_addr")
                acct_info = tracer.lookup_account(mem_addr) if tracer else None
                base_name, desc = infer_value_semantics(val, origin, ops, acct_info, mem_addr)

                if base_name is None:
                    if origin == "param":
                        base_name = f"param{input_idx}"
                        desc = "function parameter"
                    elif origin == "memory":
                        base_name = f"mem{input_idx}"
                        desc = "memory load"
                    elif origin == "constant":
                        base_name = f"const{input_idx}"
                        desc = "inline constant"
                    elif origin == "bitwise_computed":
                        base_name = f"comp{input_idx}"
                        desc = "computed via bitwise ops"
                    elif origin == "depth_limit":
                        base_name = f"intermediate{input_idx}"
                        desc = "INTERMEDIATE (depth limit reached)"
                    else:
                        base_name = f"x{input_idx}"
                        desc = "input value"
                    input_idx += 1

                name = make_unique_name(base_name)
                val_to_name[val] = name
                val_to_desc[val] = desc
                leaf_pc = op_data.get("pc")
                inputs.append((name, val, desc, origin, mem_addr, leaf_pc))

    if visited:
        ops_results = {od["result"] for od in ops}
        for val, node in visited.items():
            if node.get("op") != "leaf" and val not in ops_results:
                ops.append(node)
                ops_results.add(val)

    computed = {od["result"] for od in ops if od["op"] != "leaf"}
    ops = [od for od in ops if not (od["op"] == "leaf" and od["result"] in computed)]

    _arith_ops = {"add", "+", "sub", "-", "mul", "*", "div", "//"}
    result_to_op = {}
    for od in ops:
        if od["op"] == "leaf":
            continue
        r = od["result"]
        if r not in result_to_op:
            result_to_op[r] = od
        elif od["op"] in _arith_ops and result_to_op[r]["op"] not in _arith_ops:
            result_to_op[r] = od
    topo_sorted = []
    topo_done = set()
    topo_wip = set()

    _circular_lsh = {}
    for r, od in result_to_op.items():
        if od["op"] in ("lsh", "<<") and len(od.get("operands", [])) >= 2:
            shifted_from = od["operands"][0]
            if isinstance(shifted_from, int) and shifted_from in result_to_op:
                other = result_to_op[shifted_from]
                if other["op"] in ("rsh", ">>") and r in other.get("operands", []):
                    _circular_lsh[r] = shifted_from

    def _topo_visit(od):
        r = od["result"]
        if r in topo_done or r in topo_wip:
            return
        topo_wip.add(r)
        for operand in od.get("operands", []):
            if isinstance(operand, int) and operand in result_to_op and operand not in topo_done:
                if (
                    r in result_to_op
                    and result_to_op[r]["op"] in ("rsh", ">>")
                    and operand in _circular_lsh
                ):
                    continue
                _topo_visit(result_to_op[operand])
        topo_sorted.append(od)
        topo_done.add(r)
        topo_wip.discard(r)

    for od in ops:
        if od["op"] != "leaf":
            _topo_visit(od)

    op_by_id = {id(od): od for od in topo_sorted}
    val_to_ops = {}
    for od in topo_sorted:
        val_to_ops.setdefault(od["result"], []).append(od)
    for od in ops:
        if od["op"] == "leaf":
            val_to_ops.setdefault(od["result"], []).append(od)

    needed_op_ids = set()
    needed_for_result = set()
    needed_for_cond = set()

    needed_for_result = set()
    needed_for_cond = set()
    needed_op_ids = set()

    es_to_op = {}
    for od in topo_sorted:
        es = od.get("exec_seq")
        if es is not None:
            es_to_op[es] = od

    def _mark_needed_by_chain(seed_ops, needed_set):
        """Walk backward following operand→producer via exec_seq chain.
        Skips immediate operands (op2_imm=True) to avoid false dependencies
        from value collisions (e.g. popcount result 32 ≠ shift constant 32)."""
        queue = list(seed_ops)
        while queue:
            od = queue.pop()
            oid = id(od)
            if oid in needed_set:
                continue
            needed_set.add(oid)
            needed_op_ids.add(oid)
            operands = od.get("operands", [])
            for i, operand in enumerate(operands):
                if not isinstance(operand, int):
                    continue
                if i == 1 and od.get("op2_imm"):
                    continue
                if operand in result_to_op:
                    dep = result_to_op[operand]
                    if id(dep) not in needed_set:
                        queue.append(dep)

    target_ops = [od for od in topo_sorted if od["result"] == target_val]
    _mark_needed_by_chain(target_ops, needed_for_result)

    if visited:
        cond_seed_ops = []
        for val, node in visited.items():
            if isinstance(node, dict) and node.get("op") == "branch":
                for operand in node.get("operands", []):
                    if isinstance(operand, int) and operand in result_to_op:
                        dep = result_to_op[operand]
                        if id(dep) not in needed_for_result:
                            cond_seed_ops.append(dep)
        _mark_needed_by_chain(cond_seed_ops, needed_for_cond)

    pruned_count = len(topo_sorted) - sum(1 for od in topo_sorted if id(od) in needed_op_ids)
    topo_sorted = [od for od in topo_sorted if id(od) in needed_op_ids]
    needed_vals = {od["result"] for od in topo_sorted}
    for od in topo_sorted:
        for operand in od.get("operands", []):
            if isinstance(operand, int):
                needed_vals.add(operand)
    inputs = [(n, v, d, o, m, p) for n, v, d, o, m, p in inputs if v in needed_vals]
    ops = [
        od
        for od in ops
        if id(od) in needed_op_ids or (od["op"] == "leaf" and od["result"] in needed_vals)
    ]
    if pruned_count > 0:
        import sys as _sys

        print(f"[pruned {pruned_count} dead-end steps]", file=_sys.stderr)

    step_idx = 0
    for op_data in topo_sorted:
        if op_data["op"] == "leaf":
            continue

        result = op_data["result"]
        if result in val_to_name:
            continue

        op = op_data["op"]
        operands = op_data["operands"]

        def get_op_repr(v):
            if v in val_to_name:
                return val_to_name[v]
            if isinstance(v, int) and v in result_to_op:
                dep = result_to_op[v]
                dep_ops = dep.get("operands", [])
                dep_op = dep["op"]
                if len(dep_ops) >= 2 and dep_ops[0] in val_to_name:
                    a = val_to_name[dep_ops[0]]
                    b = dep_ops[1]
                    if dep_op in ("lsh", "<<"):
                        return f"({a} << {b})"
                    if dep_op in ("rsh", ">>"):
                        return f"({a} >> {b})"
                    if dep_op == "|":
                        return f"({a} | {fmt(b) if b not in val_to_name else val_to_name[b]})"
                    if dep_op == "&":
                        return f"({a} & {b})"
                if len(dep_ops) >= 2 and dep_ops[1] in val_to_name:
                    a = dep_ops[0]
                    b = val_to_name[dep_ops[1]]
                    if dep_op == "|":
                        return f"({fmt(a) if a not in val_to_name else val_to_name[a]} | {b})"
            if isinstance(v, int) and v < 100:
                return str(v)
            return fmt(v)

        left = get_op_repr(operands[0]) if operands else "?"
        right = get_op_repr(operands[1]) if len(operands) > 1 else None

        comment = ""
        if op == "add":
            op_str = f"{left} + {right}"
        elif op == "sub":
            op_str = f"{left} - {right}"
        elif op == "mul":
            op_str = f"{left} * {right}"
            if len(operands) > 1 and operands[1] in val_to_name:
                rname = val_to_name[operands[1]]
                if "TWO" in rname:
                    comment = "scale up to fixed-point"
        elif op == "div":
            op_str = f"{left} // {right}"
            if len(operands) > 1 and operands[1] in val_to_name:
                rname = val_to_name[operands[1]]
                if "TWO" in rname:
                    comment = "scale down from fixed-point"
                elif "DENOM" in rname:
                    comment = "apply fee denominator"
        elif op == "lsh":
            shift = operands[1] if len(operands) > 1 else 0
            op_str = f"{left} << {shift}"
        elif op == "rsh":
            shift = operands[1] if len(operands) > 1 else 0
            op_str = f"{left} >> {shift}"
        elif op == "arsh":
            shift = operands[1] if len(operands) > 1 else 0
            op_str = f"{left} >>> {shift}"
        elif op == "and":
            op_str = f"{left} & {right}"
        elif op == "or":
            op_str = f"{left} | {right}"
        elif op == "xor":
            op_str = f"{left} ^ {right}"
        elif op == "neg":
            op_str = f"-{left}"
        elif op == "mod":
            op_str = f"{left} % {right}"
        elif op == "&":
            op_str = f"{left} & {right}"
        elif op == ">>":
            op_str = f"{left} >> {right}"
        elif op == "<<":
            op_str = f"{left} << {right}"
        elif op == "|":
            op_str = f"{left} | {right}"
        else:
            raise ValueError(
                f"UNKNOWN OP TYPE '{op}' - add handler in build_formula_output! operands={operands}, result={result}"
            )

        if result == target_val:
            name = "result"
        else:
            name = f"t{step_idx}"
            step_idx += 1

        is_cond = id(op_data) not in needed_for_result and id(op_data) in needed_for_cond

        val_to_name[result] = name
        steps.append((name, op_str, result, comment, op_data.get("exec_seq"), is_cond))

    lines = []
    lines.append("=" * 70)
    lines.append(f"TRACE: {fmt(target_val)}")
    lines.append("=" * 70)
    lines.append("")

    true_inputs = [(n, v, d, o, m, p) for n, v, d, o, m, p in inputs if o != "depth_limit"]
    intermediates = [(n, v, d, o, m, p) for n, v, d, o, m, p in inputs if o == "depth_limit"]

    lines.append("INPUTS:")
    lines.append("-" * 50)
    if true_inputs:
        input_rows = []
        for name, val, desc, origin, mem_addr, leaf_pc in true_inputs:
            val_str = fmt(val).upper().replace("0X", "0x")
            if mem_addr:
                addr_str = f"@{fmt(mem_addr)}"
            elif leaf_pc is not None:
                addr_str = f"@pc:{leaf_pc}"
            else:
                addr_str = ""
            acct_str = ""
            if tracer and mem_addr:
                acct_info = tracer.lookup_account(mem_addr)
                if acct_info:
                    short, offset, acct = acct_info
                    acct_str = (
                        f" [{short}..+{offset:#x}]"
                        if offset >= 0
                        else f" [{short}..hdr-{-offset:#x}]"
                    )
            elif tracer and not mem_addr and origin == "input":
                for (pc, v), defs_list in tracer.pc_val_to_defs.items():
                    if v != val:
                        continue
                    for _, d in defs_list:
                        orig = d.get("origin", {})
                        if orig.get("type") == "MemoryLoad":
                            found_addr = orig.get("address")
                            if found_addr:
                                acct_info = tracer.lookup_account(found_addr)
                                if acct_info:
                                    short, offset, acct = acct_info
                                    addr_str = f"@{fmt(found_addr)}"
                                    acct_str = (
                                        f" [{short}..+{offset:#x}]"
                                        if offset >= 0
                                        else f" [{short}..hdr-{-offset:#x}]"
                                    )
                                    break
                    if acct_str:
                        break
            is_stack = mem_addr and 0x200000000 <= mem_addr < 0x300000000
            is_ix_data = (
                tracer
                and tracer.ix_data_start
                and mem_addr
                and tracer.ix_data_start <= mem_addr < tracer.ix_data_start + tracer.ix_data_len
            )
            if origin == "bitwise_computed":
                origin_marker = "[COMP]"
            elif origin == "constant":
                origin_marker = "[CONST]"
            elif is_ix_data:
                origin_marker = "[INSTR]"
            elif is_stack:
                origin_marker = "[STACK]"
            elif origin == "memory":
                origin_marker = "[MEM]"
            elif origin == "param":
                origin_marker = "[PARAM]"
            else:
                origin_marker = "[IN]"
            result_ops_use_val = any(
                val in od.get("operands", []) for od in topo_sorted if id(od) in needed_for_result
            )
            is_cond_input = not result_ops_use_val and val in needed_vals
            input_rows.append(
                (origin_marker, name, val_str, addr_str, acct_str, desc, is_cond_input)
            )
        name_w = max(len(r[1]) for r in input_rows)
        val_w = max(len(r[2]) for r in input_rows)
        addr_w = max(len(r[3]) for r in input_rows)
        for origin_marker, name, val_str, addr_str, acct_str, desc, is_cond_input in input_rows:
            cond_prefix = "[cond] " if is_cond_input else ""
            lines.append(
                f"  {cond_prefix}{origin_marker:7} {name:<{name_w}} = {val_str:>{val_w}}   {addr_str:<{addr_w}}{acct_str}  # {desc}"
            )
    else:
        lines.append("  (no traced inputs)")

    if intermediates:
        lines.append("")
        lines.append("INTERMEDIATES (depth limit - could be traced further):")
        lines.append("-" * 50)
        int_name_w = max(len(n) for n, v, d, o, m, p in intermediates)
        int_val_w = max(len(fmt(v)) for n, v, d, o, m, p in intermediates)
        for name, val, desc, origin, mem_addr, leaf_pc in intermediates:
            val_str = fmt(val)
            lines.append(f"  [TRUNC] {name:<{int_name_w}} = {val_str:>{int_val_w}}  # {desc}")
    lines.append("")

    branch_annotations = {}
    branch_nodes = [od for od in ops if od.get("op") == "branch"]
    if visited:
        for val, node in visited.items():
            if isinstance(node, dict) and node.get("op") == "branch" and node not in branch_nodes:
                branch_nodes.append(node)
    for bn in branch_nodes:
        bi = bn.get("branch_info", {})
        tk = "taken" if bi.get("taken") else "not taken"
        alt_steps = bi.get("alt_steps", 0)
        ops_vals = bn.get("operands", [])
        left_val = ops_vals[0] if ops_vals else None
        right_val = ops_vals[1] if len(ops_vals) > 1 else None
        left_name = val_to_name.get(left_val, fmt(left_val)) if left_val is not None else "?"
        right_name = val_to_name.get(right_val, fmt(right_val)) if right_val is not None else "?"
        import re as _re

        cond_raw = bi.get("condition", "?")
        op_match = _re.search(r"(==|!=|>=|<=|<s|>s|<|>)", cond_raw)
        cmp_op = op_match.group(1) if op_match else "?"
        visible_names = {n for n, _, _, _, _, is_c in steps if not is_c or show_cond}
        visible_names.update(n for n, _, _, _, _, _ in inputs)

        def _branch_operand_str(name, val):
            if val is None:
                return "?"
            if name == fmt(val):
                return name
            if name in visible_names:
                return f"{name} ({fmt(val)})"
            return fmt(val)

        left_show = _branch_operand_str(left_name, left_val)
        right_show = _branch_operand_str(right_name, right_val)
        annotation = f"if {left_show} {cmp_op} {right_show}: {tk}, alt {alt_steps} steps"
        gated_es = bn.get("gates_exec_seq")
        if tracer and gated_es is not None:
            gated_inst = tracer.insts_by_seq.get(gated_es)
            if gated_inst:
                for rc in gated_inst.get("register_changes", []):
                    if rc["register"] != 11 and rc["value_before"] != rc["value_after"]:
                        gated_val = rc["value_after"]
                        if gated_val not in branch_annotations:
                            branch_annotations[gated_val] = annotation
                        break

    branch_info_list = []
    for gated_val, annotation in branch_annotations.items():
        bn = None
        for b in branch_nodes:
            bi = b.get("branch_info", {})
            if b.get("gates_exec_seq") is not None:
                gated_inst = tracer.insts_by_seq.get(b["gates_exec_seq"]) if tracer else None
                if gated_inst:
                    for rc in gated_inst.get("register_changes", []):
                        if rc["register"] != 11 and rc["value_after"] == gated_val:
                            bn = b
                            break
            if bn:
                break
        op_vals = set()
        if bn:
            for ov in bn.get("operands", []):
                if isinstance(ov, int):
                    op_vals.add(ov)
        branch_info_list.append((annotation, op_vals, gated_val))

    visible_steps = [
        (n, o, r, c, e, is_c) for n, o, r, c, e, is_c in steps if not is_c or show_cond
    ]

    pending_branches = {}
    for annotation, op_vals, gated_val in branch_info_list:
        last_dep_idx = -1
        gated_idx = -1
        for i, (_, _, sresult, _, _, _) in enumerate(visible_steps):
            if sresult in op_vals:
                last_dep_idx = i
            if sresult == gated_val:
                gated_idx = i
        if last_dep_idx >= 0:
            pending_branches.setdefault(last_dep_idx, []).append(annotation)
        elif gated_idx >= 0:
            pending_branches.setdefault(("before", gated_idx), []).append(annotation)
        else:
            pending_branches.setdefault(("end",), []).append(annotation)

    lines.append("COMPUTATION:")
    lines.append("-" * 50)
    for i, (name, op_str, result, comment, _, is_cond) in enumerate(visible_steps):
        if ("before", i) in pending_branches:
            for ann in pending_branches[("before", i)]:
                lines.append(f"  {'':12}   # BRANCH: {ann}")
        result_str = fmt(result)
        prefix = "[cond] " if is_cond else ""
        line = f"  {prefix}{name:12} = {op_str}  # => {result_str}"
        if comment:
            line += f"  ({comment})"
        lines.append(line)
        if i in pending_branches:
            for ann in pending_branches[i]:
                lines.append(f"  {'':12}   # BRANCH: {ann}")
    if ("end",) in pending_branches:
        for ann in pending_branches[("end",)]:
            lines.append(f"  {'':12}   # BRANCH: {ann}")
    lines.append("")

    ops_by_result = {op_data["result"]: op_data for op_data in ops if op_data["op"] != "leaf"}

    def find_input_deps(val, visited=None):
        """Find all leaf inputs that contribute to this value."""
        if visited is None:
            visited = set()
        if val in visited:
            return set()
        visited.add(val)

        if val not in ops_by_result:
            return {val} if val in val_to_name else set()

        op_data = ops_by_result[val]
        deps = set()
        for operand in op_data["operands"]:
            deps |= find_input_deps(operand, visited)
        return deps

    input_deps = find_input_deps(target_val)
    dep_names = sorted([val_to_name[v] for v in input_deps if v in val_to_name])

    if target_val in ops_by_result:
        final_op = ops_by_result[target_val]
        op = final_op["op"]
        operands = final_op["operands"]
        op_names = [val_to_name.get(o, fmt(o)) for o in operands]
        op_map = {
            "add": "+",
            "sub": "-",
            "mul": "*",
            "div": "//",
            "lsh": "<<",
            "rsh": ">>",
            "arsh": ">>>",
            "and": "&",
            "or": "|",
            "xor": "^",
            "neg": "-",
            "mod": "%",
        }
        op_sym = op_map.get(op, op)
        if len(op_names) >= 2:
            formula = f"{op_names[0]} {op_sym} {op_names[1]}"
        else:
            formula = f"{op_sym}({', '.join(op_names)})"
    else:
        formula = val_to_name.get(target_val, fmt(target_val))

    lines.append("SUMMARY:")
    lines.append("-" * 50)
    lines.append(f"  Final step: result = {formula}")
    if dep_names:
        lines.append(f"  Depends on: {', '.join(dep_names)}")
    lines.append(f"  Total steps: {len(steps)}")
    lines.append("")

    if verify and steps:
        lines.append("VERIFICATION:")
        lines.append("-" * 50)
        verify_steps = [(n, o, r, c) for n, o, r, c, _, _cond in steps]
        input_names = {n for n, v, d, o, m, p in inputs}
        step_names = {n for n, o, r, c, _, _cond in steps}
        all_known = input_names | step_names
        verify_inputs = list(inputs)
        for val, name in val_to_name.items():
            if name not in all_known:
                verify_inputs.append((name, val, "inlined leaf", "input", None, None))
        success, errors, computed = verify_computation(verify_inputs, verify_steps, target_val)

        if success:
            lines.append("  ✓ All intermediate results verified")
            lines.append("  ✓ Final result matches target")
            lines.append(f"  Status: PASS ({len(steps)} steps verified)")
        else:
            lines.append("  ✗ Verification FAILED")
            lines.append("")
            for err in errors:
                for err_line in err.split("\n"):
                    lines.append(f"  {err_line}")
            lines.append("")
            lines.append(f"  Status: FAIL ({len(errors)} error(s))")
        lines.append("")

    lines.append("=" * 70)

    return "\n".join(lines)


def main():
    """Trace a value backwards through exact dataflow edges.

    Usage: trace_value.py <trace.json> <value> [--depth N] [-n N] [--no-verify]
    """
    if len(sys.argv) < 3 or sys.argv[2].startswith("--"):
        print("Usage: trace_value.py <trace.json> <value> [--depth N] [-n N] [--no-verify]")
        return

    sys.setrecursionlimit(5000)

    trace = load(sys.argv[1])
    t = Tracer(trace)

    if "--binary" in sys.argv:
        i = sys.argv.index("--binary")
        binary_path = sys.argv[i + 1]
        print(f"Loading binary: {binary_path}", file=sys.stderr)
        t.load_binary(binary_path)
        print(
            f"CFG: {len(t.cfg.instructions)} instructions, "
            f"{len(t.cfg.blocks)} blocks, "
            f"{len(t.cfg.ipdom)} branch IPDOMs",
            file=sys.stderr,
        )

    max_depth = 1024
    if "--depth" in sys.argv:
        i = sys.argv.index("--depth")
        max_depth = int(sys.argv[i + 1])

    verify_mode = "--no-verify" not in sys.argv
    show_cond = "--show-cond" in sys.argv

    occurrence_idx = 0
    if "--occurrence" in sys.argv:
        i = sys.argv.index("--occurrence")
        occurrence_idx = int(sys.argv[i + 1])
    elif "-n" in sys.argv:
        i = sys.argv.index("-n")
        occurrence_idx = int(sys.argv[i + 1])

    val = int(sys.argv[2], 0)
    occs = t.producers.get(val, [])

    if not occs:
        print(f"Value {fmt(val)} not found")
        return

    occs.sort(key=lambda x: x[0])

    _arith_prefixes = ("add", "sub", "mul", "div", "rsh", "lsh", "or", "and", "xor", "arsh", "mod")
    arith_occs = []
    for i, (seq, reg, inst) in enumerate(occs):
        mnem = inst.get("mnemonic", "") if isinstance(inst, dict) else ""
        op = mnem.split()[0] if mnem else ""
        if any(op.startswith(p) for p in _arith_prefixes):
            if "div" in op and ", 58" in mnem:
                continue
            if op.startswith("add") and (mnem.endswith(", 1") or mnem.endswith(", -1")):
                continue
            arith_occs.append((i, seq, reg, inst))

    if not arith_occs:
        print(f"No arithmetic producer found for {fmt(val)}")
        print(f"Total producers: {len(occs)}")
        for seq, reg, inst in occs[:10]:
            m = inst.get("mnemonic", "?") if isinstance(inst, dict) else "?"
            print(f"  exec_seq={seq} r{reg} {m}")
        return

    if occurrence_idx >= len(arith_occs):
        occurrence_idx = len(arith_occs) - 1

    _, first_exec_seq, first_reg, first_inst = arith_occs[occurrence_idx]
    first_mnem = first_inst.get("mnemonic", "") if isinstance(first_inst, dict) else ""
    print(f"Tracing from: exec_seq={first_exec_seq} {first_mnem}", file=sys.stderr)

    visited = {}
    ops = t.trace_edges(first_exec_seq, visited, max_depth=max_depth)

    n_leaves = len([o for o in ops if o["op"] == "leaf"])
    print(
        f"Traced: {len(ops)} ops ({n_leaves} leaves, {len(ops) - n_leaves} compute)",
        file=sys.stderr,
    )

    print(
        build_formula_output(
            ops, val, verify=verify_mode, tracer=t, visited=visited, show_cond=show_cond
        )
    )

    resolved = set(visited.keys())
    unresolved = set()
    for op in ops:
        if op.get("origin") == "control_dep" or op.get("op") == "branch":
            continue
        for operand in op.get("operands", []):
            if isinstance(operand, int) and operand not in resolved and operand > 0xFF:
                unresolved.add(operand)
    if unresolved:
        print(f"\nUnresolved: {len(unresolved)}", file=sys.stderr)
        for v in sorted(unresolved):
            print(f"  {v} (0x{v:X})", file=sys.stderr)
    else:
        print("All values resolved.", file=sys.stderr)


if __name__ == "__main__":
    main()
