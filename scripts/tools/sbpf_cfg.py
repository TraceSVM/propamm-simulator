#!/usr/bin/env python3
"""
Static CFG and post-dominator analysis for sBPF (Solana BPF) binaries.

Parses an sBPF ELF, builds a control flow graph at the basic-block level,
computes the post-dominator tree (per function), and exports an IPDOM
mapping used by trace_value.py for dynamic control dependence analysis.

Usage (standalone test):
    python3 sbpf_cfg.py <program.so> [--dump] [--dot]
"""

import struct
import sys
from collections import defaultdict

COND_BRANCH_OPCODES = {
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

JA_OPCODE = 0x05
CALL_OPCODE = 0x85
SYSCALL_OPCODE = 0x8D
EXIT_OPCODE = 0x95
LDDW_OPCODE = 0x18

BRANCH_COND = {
    0x15: "==",
    0x1D: "==",
    0x25: ">",
    0x2D: ">",
    0x35: ">=",
    0x3D: ">=",
    0x45: "&",
    0x4D: "&",
    0x55: "!=",
    0x5D: "!=",
    0x65: ">s",
    0x6D: ">s",
    0x75: ">=s",
    0x7D: ">=s",
    0xA5: "<",
    0xAD: "<",
    0xB5: "<=",
    0xBD: "<=",
    0xC5: "<s",
    0xCD: "<s",
    0xD5: "<=s",
    0xDD: "<=s",
}


class SbpfInst:
    """Decoded sBPF instruction."""

    __slots__ = ("dst", "imm", "offset", "opcode", "pc", "src")

    def __init__(self, pc, opcode, dst, src, offset, imm):
        self.pc = pc
        self.opcode = opcode
        self.dst = dst
        self.src = src
        self.offset = offset
        self.imm = imm

    def is_cond_branch(self):
        return self.opcode in COND_BRANCH_OPCODES

    def is_ja(self):
        return self.opcode == JA_OPCODE

    def is_call(self):
        return self.opcode == CALL_OPCODE and self.src == 1

    def is_syscall(self):
        return (self.opcode == CALL_OPCODE and self.src == 0) or self.opcode == SYSCALL_OPCODE

    def is_exit(self):
        return self.opcode == EXIT_OPCODE

    def is_lddw(self):
        return self.opcode == LDDW_OPCODE

    def branch_target(self):
        """Target PC for branch/jump instructions."""
        return self.pc + 1 + self.offset

    def call_target(self):
        """Target PC for local call instructions."""
        return self.pc + 1 + self.imm

    def is_reg_reg(self):
        """True if this branch compares two registers (vs reg-imm)."""
        return (self.opcode & 0x08) != 0

    def condition_str(self):
        """Human-readable condition string."""
        cond = BRANCH_COND.get(self.opcode, "?")
        if self.is_reg_reg():
            return f"r{self.dst} {cond} r{self.src}"
        else:
            return f"r{self.dst} {cond} {self.imm}"


class BasicBlock:
    """A basic block in the CFG."""

    __slots__ = ("end_pc", "preds", "start_pc", "succs", "terminator")

    def __init__(self, start_pc):
        self.start_pc = start_pc
        self.end_pc = start_pc
        self.succs = []
        self.preds = []
        self.terminator = None


EXIT_NODE = -1


class SbpfCFG:
    """Control flow graph for an sBPF program.

    Builds per-function CFGs and computes post-dominator trees.
    """

    def __init__(self, binary_path):
        self.instructions = {}
        self.blocks = {}
        self.pc_to_block = {}
        self.functions = {}
        self.ipdom = {}
        self.lddw_imm_hi = {}
        self._lddw_pcs = set()

        self._parse_binary(binary_path)
        self._build_cfg()
        self._find_functions()
        self._compute_postdominators()

    def _parse_binary(self, path):
        """Parse sBPF ELF and decode all instructions."""
        with open(path, "rb") as f:
            data = f.read()

        e_shoff = struct.unpack_from("<Q", data, 40)[0]
        e_shentsize = struct.unpack_from("<H", data, 58)[0]
        e_shnum = struct.unpack_from("<H", data, 60)[0]
        e_shstrndx = struct.unpack_from("<H", data, 62)[0]
        shstr_base = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]

        text_offset = None
        text_size = None
        for i in range(e_shnum):
            base = e_shoff + i * e_shentsize
            sh_name_idx = struct.unpack_from("<I", data, base)[0]
            name_end = data.index(b"\0", shstr_base + sh_name_idx)
            name = data[shstr_base + sh_name_idx : name_end].decode("ascii", errors="replace")
            if name == ".text":
                text_offset = struct.unpack_from("<Q", data, base + 24)[0]
                text_size = struct.unpack_from("<Q", data, base + 32)[0]
                break

        if text_offset is None:
            raise ValueError("No .text section found in ELF")

        n_insts = text_size // 8
        for i in range(n_insts):
            off = text_offset + i * 8
            raw = struct.unpack_from("<BBHI", data, off)
            opcode = raw[0]
            regs = raw[1]
            offset = raw[2]
            imm = raw[3]
            if offset >= 0x8000:
                offset -= 0x10000
            if imm >= 0x80000000:
                imm -= 0x100000000
            dst = regs & 0x0F
            src = (regs >> 4) & 0x0F
            pc = i

            if opcode == 0x00 and pc > 0 and (pc - 1) in self._lddw_pcs:
                self.lddw_imm_hi[pc - 1] = imm & 0xFFFFFFFF
                continue

            inst = SbpfInst(pc, opcode, dst, src, offset, imm)
            self.instructions[pc] = inst

            if opcode == LDDW_OPCODE:
                self._lddw_pcs.add(pc)

        self._max_pc = n_insts - 1

    def _next_real_pc(self, pc):
        """Next PC that isn't a lddw continuation slot."""
        npc = pc + 2 if pc in self._lddw_pcs else pc + 1
        return npc if npc <= self._max_pc else None

    def _build_cfg(self):
        """Build basic blocks and CFG edges."""
        leaders = {0}

        for pc, inst in self.instructions.items():
            if inst.is_cond_branch():
                leaders.add(inst.branch_target())
                npc = self._next_real_pc(pc)
                if npc is not None:
                    leaders.add(npc)
            elif inst.is_ja():
                leaders.add(inst.branch_target())
                npc = self._next_real_pc(pc)
                if npc is not None:
                    leaders.add(npc)
            elif inst.is_call():
                leaders.add(inst.call_target())
                npc = self._next_real_pc(pc)
                if npc is not None:
                    leaders.add(npc)
            elif inst.is_exit():
                npc = self._next_real_pc(pc)
                if npc is not None:
                    leaders.add(npc)

        valid_pcs = set(self.instructions.keys())
        leaders = sorted(leaders & valid_pcs)

        leader_set = set(leaders)
        for i, leader_pc in enumerate(leaders):
            bb = BasicBlock(leader_pc)
            pc = leader_pc
            while True:
                if pc not in self.instructions:
                    break
                inst = self.instructions[pc]
                bb.end_pc = pc
                self.pc_to_block[pc] = leader_pc
                if inst.is_lddw():
                    self.pc_to_block[pc + 1] = leader_pc

                if inst.is_cond_branch() or inst.is_ja() or inst.is_exit() or inst.is_call():
                    bb.terminator = inst
                    break
                npc = self._next_real_pc(pc)
                if npc is None or npc in leader_set:
                    break
                pc = npc
            self.blocks[leader_pc] = bb

        for bb in self.blocks.values():
            term = bb.terminator
            if term is None:
                npc = self._next_real_pc(bb.end_pc)
                if npc is not None and npc in self.blocks:
                    bb.succs.append(npc)
            elif term.is_cond_branch():
                npc = self._next_real_pc(term.pc)
                if npc is not None and npc in self.blocks:
                    bb.succs.append(npc)
                tgt = term.branch_target()
                if tgt in self.blocks:
                    bb.succs.append(tgt)
            elif term.is_ja():
                tgt = term.branch_target()
                if tgt in self.blocks:
                    bb.succs.append(tgt)
            elif term.is_call():
                npc = self._next_real_pc(term.pc)
                if npc is not None and npc in self.blocks:
                    bb.succs.append(npc)
            elif term.is_exit():
                pass

        for bb in self.blocks.values():
            for succ_pc in bb.succs:
                if succ_pc in self.blocks:
                    self.blocks[succ_pc].preds.append(bb.start_pc)

    def _find_functions(self):
        """Identify function boundaries from call targets."""
        entries = {0}
        for inst in self.instructions.values():
            if inst.is_call():
                entries.add(inst.call_target())

        entries = sorted(entries & set(self.blocks.keys()))
        entry_set = set(entries)

        call_fallthroughs = {}
        for bb in self.blocks.values():
            if bb.terminator and bb.terminator.is_call():
                ft = self._next_real_pc(bb.terminator.pc)
                if ft is not None:
                    call_fallthroughs[ft] = bb.start_pc

        for entry_pc in entries:
            func_blocks = set()
            worklist = [(entry_pc, False)]
            visited = set()
            while worklist:
                bpc, is_ft = worklist.pop()
                if bpc in visited:
                    continue
                visited.add(bpc)
                if bpc != entry_pc and bpc in entry_set and not is_ft:
                    continue
                func_blocks.add(bpc)
                bb = self.blocks.get(bpc)
                if bb:
                    for s in bb.succs:
                        s_is_ft = (
                            bb.terminator is not None
                            and bb.terminator.is_call()
                            and s == self._next_real_pc(bb.terminator.pc)
                        )
                        worklist.append((s, s_is_ft))
            self.functions[entry_pc] = func_blocks

    def _compute_postdominators(self):
        """Compute post-dominator tree per function using iterative algorithm.

        Uses Cooper, Harvey, Kennedy (2001) "A Simple, Fast Dominance Algorithm"
        applied to the reversed CFG.
        """
        for entry_pc, func_blocks in self.functions.items():
            if not func_blocks:
                continue
            ipdom_map = self._postdom_for_function(entry_pc, func_blocks)
            for bpc in func_blocks:
                bb = self.blocks.get(bpc)
                if bb and bb.terminator and bb.terminator.is_cond_branch():
                    ipdom_bpc = ipdom_map.get(bpc)
                    if ipdom_bpc is not None and ipdom_bpc != EXIT_NODE:
                        self.ipdom[bb.terminator.pc] = ipdom_bpc
                    elif ipdom_bpc == EXIT_NODE:
                        self.ipdom[bb.terminator.pc] = EXIT_NODE

    def _postdom_for_function(self, entry_pc, func_blocks):
        """Compute post-dominators for one function.

        Returns dict mapping block start_pc -> ipdom block start_pc.
        Uses Cooper, Harvey, Kennedy (2001) iterative dominator algorithm
        on the REVERSE CFG (dominators on reverse CFG = post-dominators on
        forward CFG).
        """
        blocks_list = sorted(func_blocks)
        block_set = set(blocks_list)

        rev_succs = defaultdict(list)
        rev_preds = defaultdict(list)

        exit_blocks = set()
        for bpc in blocks_list:
            bb = self.blocks.get(bpc)
            if not bb:
                continue
            fwd_succs = [s for s in bb.succs if s in block_set]
            if not fwd_succs or (bb.terminator and bb.terminator.is_exit()):
                exit_blocks.add(bpc)
            for s in fwd_succs:
                rev_succs[s].append(bpc)
                rev_preds[bpc].append(s)

        for eb in exit_blocks:
            rev_succs[EXIT_NODE].append(eb)
            rev_preds[eb].append(EXIT_NODE)

        all_nodes = set([EXIT_NODE] + blocks_list)
        rpo = self._reverse_postorder(EXIT_NODE, rev_succs, all_nodes)
        rpo_num = {node: i for i, node in enumerate(rpo)}

        idom = {node: None for node in all_nodes}
        idom[EXIT_NODE] = EXIT_NODE

        def intersect(b1, b2):
            while b1 != b2:
                while rpo_num.get(b1, len(rpo)) > rpo_num.get(b2, len(rpo)):
                    b1 = idom[b1]
                    if b1 is None:
                        return None
                while rpo_num.get(b2, len(rpo)) > rpo_num.get(b1, len(rpo)):
                    b2 = idom[b2]
                    if b2 is None:
                        return None
            return b1

        changed = True
        for _ in range(200):
            if not changed:
                break
            changed = False
            for node in rpo:
                if node == EXIT_NODE:
                    continue
                preds = rev_preds.get(node, [])
                processed = [p for p in preds if idom.get(p) is not None]
                if not processed:
                    continue
                new_idom = processed[0]
                for p in processed[1:]:
                    new_idom = intersect(new_idom, p)
                    if new_idom is None:
                        break
                if new_idom is not None and idom[node] != new_idom:
                    idom[node] = new_idom
                    changed = True

        return idom

    def _reverse_postorder(self, root, succs, all_nodes):
        """Compute reverse postorder traversal of a directed graph."""
        visited = set()
        postorder = []

        def dfs(node):
            if node in visited:
                return
            visited.add(node)
            for s in succs.get(node, []):
                if s in all_nodes:
                    dfs(s)
            postorder.append(node)

        old_limit = sys.getrecursionlimit()
        sys.setrecursionlimit(max(old_limit, len(all_nodes) + 100))
        dfs(root)
        sys.setrecursionlimit(old_limit)
        return list(reversed(postorder))

    def get_ipdom(self, branch_pc):
        """Get the immediate post-dominator PC for a conditional branch.

        Returns an int (the IPDOM block's start PC), EXIT_NODE (-1) if the
        branch post-dominates to function exit, or None if unknown.
        """
        return self.ipdom.get(branch_pc)

    def get_branch_info(self, branch_pc):
        """Get condition info for a branch instruction.

        Returns (dst_reg, src_reg_or_None, condition_str, is_reg_reg) or None.
        """
        inst = self.instructions.get(branch_pc)
        if inst is None or not inst.is_cond_branch():
            return None
        src = inst.src if inst.is_reg_reg() else None
        return (inst.dst, src, inst.condition_str(), inst.is_reg_reg())

    def alt_path_length(self, branch_pc, taken_in_trace):
        """DTA++ check: count instructions on the alternative (not-executed) path.

        Walks the static CFG from the branch's not-taken direction until
        reaching a call, exit, back-edge, or the IPDOM.  Returns the number
        of instructions on the alternative path.

        A long alternative path (>= 10 instructions) indicates a value-selection
        branch (tier selection, fee regime).  A short one (<= 5) is typically
        an error guard that just sets an error code and exits.
        """
        inst = self.instructions.get(branch_pc)
        if inst is None or not inst.is_cond_branch():
            return 0

        if taken_in_trace:
            alt_start = self._next_real_pc(branch_pc)
        else:
            alt_start = inst.branch_target()

        if alt_start is None or alt_start not in self.blocks:
            return 0

        ipdom = self.get_ipdom(branch_pc)

        count = 0
        visited_blocks = set()
        worklist = [alt_start]

        for _ in range(30):
            if not worklist:
                break
            bpc = worklist.pop(0)
            if bpc in visited_blocks:
                continue
            visited_blocks.add(bpc)

            if isinstance(ipdom, int) and ipdom >= 0 and bpc == ipdom:
                break

            bb = self.blocks.get(bpc)
            if not bb:
                continue

            pc = bb.start_pc
            while pc is not None and pc <= bb.end_pc:
                ci = self.instructions.get(pc)
                if ci:
                    count += 1
                pc = self._next_real_pc(pc) if ci else None

            if bb.terminator and (bb.terminator.is_call() or bb.terminator.is_exit()):
                break
            for s in bb.succs:
                worklist.append(s)

        return count


def main():
    """Test: dump CFG stats and post-dominators."""
    if len(sys.argv) < 2:
        print("Usage: sbpf_cfg.py <program.so> [--dump]")
        return

    path = sys.argv[1]
    cfg = SbpfCFG(path)

    print(f"Instructions: {len(cfg.instructions)}")
    print(f"Basic blocks:  {len(cfg.blocks)}")
    print(f"Functions:     {len(cfg.functions)}")

    n_branches = sum(1 for inst in cfg.instructions.values() if inst.is_cond_branch())
    n_ipdom = len(cfg.ipdom)
    n_exit_ipdom = sum(1 for v in cfg.ipdom.values() if v == EXIT_NODE)
    print(f"Cond branches: {n_branches}")
    print(f"IPDOMs found:  {n_ipdom} ({n_exit_ipdom} → EXIT)")

    if "--dump" in sys.argv:
        print("\nConditional branches with IPDOM:")
        for pc in sorted(cfg.ipdom.keys()):
            inst = cfg.instructions[pc]
            ipdom = cfg.ipdom[pc]
            ipdom_str = "EXIT" if ipdom == EXIT_NODE else f"pc:{ipdom}"
            print(f"  pc:{pc:<6d} {inst.condition_str():<20s} IPDOM={ipdom_str}")


if __name__ == "__main__":
    main()
