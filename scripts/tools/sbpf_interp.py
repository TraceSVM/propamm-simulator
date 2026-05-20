#!/usr/bin/env python3
"""
Minimal sBPF interpreter for DTA++ alternative path execution.

Given a register + memory snapshot at a branch point, executes the
not-taken path concretely to determine if the branch is value-influencing
(different output) or an error guard (abort/panic).

Based on Kang et al. 2011 "DTA++: Dynamic Taint Analysis with Targeted
Control-Flow Propagation" (NDSS).
"""

MASK64 = 0xFFFFFFFFFFFFFFFF
MASK32 = 0xFFFFFFFF

ABORT_HASHES = {
    0x71E3CF81,
    0x686093BB,
}
LOG_HASHES = {
    0x207559BD,
    0x5C2A3178,
    0xE57FE1C4,
    0xB818A307,
}
MEMCPY_HASH = 0xB2C035F7
MEMSET_HASH = 0x5FDCDE31
MEMCMP_HASH = 0x37A32A7E

FRAME_SIZE = 4096


def _sign64(v):
    """Interpret u64 as signed i64."""
    return v - (1 << 64) if v >= (1 << 63) else v


def _sign32(v):
    """Interpret u32 as signed i32."""
    v &= MASK32
    return v - (1 << 32) if v >= (1 << 31) else v


def _sext_imm32(imm):
    """Sign-extend a 32-bit immediate to 64 bits (Python int)."""
    if imm < 0:
        return imm & MASK64
    return imm


class InterpState:
    """Machine state for the mini-interpreter."""

    __slots__ = ("call_stack", "halt_reason", "halted", "mem", "pc", "regs", "step_count")

    def __init__(self, regs, mem, pc):
        self.regs = list(regs)
        self.mem = dict(mem)
        self.pc = pc
        self.halted = False
        self.halt_reason = None
        self.step_count = 0
        self.call_stack = []

    def mem_read(self, addr, size):
        """Read `size` bytes at `addr`. Returns int or None if unmapped."""
        val = 0
        for i in range(size):
            b = self.mem.get(addr + i)
            if b is None:
                return None
            val |= b << (i * 8)
        return val

    def mem_write(self, addr, size, val):
        """Write `size` bytes at `addr`."""
        for i in range(size):
            self.mem[addr + i] = (val >> (i * 8)) & 0xFF

    def halt(self, reason):
        self.halted = True
        self.halt_reason = reason


def interpret(cfg, state, stop_pc=None, max_steps=500):
    """Execute sBPF from state.pc until stop_pc, halt, or step limit.

    Args:
        cfg: SbpfCFG with instructions and lddw_imm_hi dicts.
        state: InterpState (mutated in place).
        stop_pc: PC to stop at (IPDOM), or None.
        max_steps: safety limit.

    Returns the (mutated) state.
    """
    while state.step_count < max_steps and not state.halted:
        if stop_pc is not None and state.pc == stop_pc:
            state.halt("reached_ipdom")
            break

        inst = cfg.instructions.get(state.pc)
        if inst is None:
            state.halt("invalid_pc")
            break

        _exec_one(cfg, state, inst)
        state.step_count += 1

    if not state.halted:
        state.halt("step_limit")

    return state


def _exec_one(cfg, state, inst):
    """Execute a single instruction, advancing state.pc."""
    op = inst.opcode
    d = inst.dst
    s = inst.src
    imm = inst.imm
    off = inst.offset
    r = state.regs

    npc = cfg._next_real_pc(inst.pc)
    if npc is None:
        npc = inst.pc + 1

    if op == 0x07:
        r[d] = (r[d] + _sext_imm32(imm)) & MASK64
        state.pc = npc
    elif op == 0x0F:
        r[d] = (r[d] + r[s]) & MASK64
        state.pc = npc
    elif op == 0x17:
        r[d] = (r[d] - _sext_imm32(imm)) & MASK64
        state.pc = npc
    elif op == 0x1F:
        r[d] = (r[d] - r[s]) & MASK64
        state.pc = npc
    elif op == 0x27:
        r[d] = (r[d] * _sext_imm32(imm)) & MASK64
        state.pc = npc
    elif op == 0x2F:
        r[d] = (r[d] * r[s]) & MASK64
        state.pc = npc
    elif op == 0x37:
        if imm == 0:
            state.halt("div_by_zero")
            return
        r[d] = (r[d] // (_sext_imm32(imm) & MASK64)) & MASK64
        state.pc = npc
    elif op == 0x3F:
        if r[s] == 0:
            state.halt("div_by_zero")
            return
        r[d] = (r[d] // r[s]) & MASK64
        state.pc = npc
    elif op == 0x47:
        r[d] = (r[d] | _sext_imm32(imm)) & MASK64
        state.pc = npc
    elif op == 0x4F:
        r[d] = (r[d] | r[s]) & MASK64
        state.pc = npc
    elif op == 0x57:
        r[d] = (r[d] & _sext_imm32(imm)) & MASK64
        state.pc = npc
    elif op == 0x5F:
        r[d] = (r[d] & r[s]) & MASK64
        state.pc = npc
    elif op == 0x67:
        r[d] = (r[d] << (imm & 63)) & MASK64
        state.pc = npc
    elif op == 0x6F:
        r[d] = (r[d] << (r[s] & 63)) & MASK64
        state.pc = npc
    elif op == 0x77:
        r[d] = (r[d] >> (imm & 63)) & MASK64
        state.pc = npc
    elif op == 0x7F:
        r[d] = (r[d] >> (r[s] & 63)) & MASK64
        state.pc = npc
    elif op == 0x87:
        r[d] = (-r[d]) & MASK64
        state.pc = npc
    elif op == 0x97:
        if imm == 0:
            state.halt("div_by_zero")
            return
        r[d] = (r[d] % (_sext_imm32(imm) & MASK64)) & MASK64
        state.pc = npc
    elif op == 0x9F:
        if r[s] == 0:
            state.halt("div_by_zero")
            return
        r[d] = (r[d] % r[s]) & MASK64
        state.pc = npc
    elif op == 0xA7:
        r[d] = (r[d] ^ _sext_imm32(imm)) & MASK64
        state.pc = npc
    elif op == 0xAF:
        r[d] = (r[d] ^ r[s]) & MASK64
        state.pc = npc
    elif op == 0xB7:
        r[d] = _sext_imm32(imm) & MASK64
        state.pc = npc
    elif op == 0xBF:
        r[d] = r[s]
        state.pc = npc
    elif op == 0xC7:
        sh = imm & 63
        r[d] = (_sign64(r[d]) >> sh) & MASK64
        state.pc = npc
    elif op == 0xCF:
        sh = r[s] & 63
        r[d] = (_sign64(r[d]) >> sh) & MASK64
        state.pc = npc

    elif op == 0x04:
        r[d] = ((r[d] & MASK32) + (imm & MASK32)) & MASK32
        state.pc = npc
    elif op == 0x0C:
        r[d] = ((r[d] & MASK32) + (r[s] & MASK32)) & MASK32
        state.pc = npc
    elif op == 0x14:
        r[d] = ((r[d] & MASK32) - (imm & MASK32)) & MASK32
        state.pc = npc
    elif op == 0x1C:
        r[d] = ((r[d] & MASK32) - (r[s] & MASK32)) & MASK32
        state.pc = npc
    elif op == 0x24:
        r[d] = ((r[d] & MASK32) * (imm & MASK32)) & MASK32
        state.pc = npc
    elif op == 0x2C:
        r[d] = ((r[d] & MASK32) * (r[s] & MASK32)) & MASK32
        state.pc = npc
    elif op == 0x34:
        if (imm & MASK32) == 0:
            state.halt("div_by_zero")
            return
        r[d] = ((r[d] & MASK32) // (imm & MASK32)) & MASK32
        state.pc = npc
    elif op == 0x3C:
        if (r[s] & MASK32) == 0:
            state.halt("div_by_zero")
            return
        r[d] = ((r[d] & MASK32) // (r[s] & MASK32)) & MASK32
        state.pc = npc
    elif op == 0x44:
        r[d] = (r[d] | imm) & MASK32
        state.pc = npc
    elif op == 0x4C:
        r[d] = (r[d] | r[s]) & MASK32
        state.pc = npc
    elif op == 0x54:
        r[d] = (r[d] & imm) & MASK32
        state.pc = npc
    elif op == 0x5C:
        r[d] = (r[d] & r[s]) & MASK32
        state.pc = npc
    elif op == 0x64:
        r[d] = ((r[d] & MASK32) << (imm & 31)) & MASK32
        state.pc = npc
    elif op == 0x6C:
        r[d] = ((r[d] & MASK32) << (r[s] & 31)) & MASK32
        state.pc = npc
    elif op == 0x74:
        r[d] = ((r[d] & MASK32) >> (imm & 31)) & MASK32
        state.pc = npc
    elif op == 0x7C:
        r[d] = ((r[d] & MASK32) >> (r[s] & 31)) & MASK32
        state.pc = npc
    elif op == 0x84:
        r[d] = (-(r[d] & MASK32)) & MASK32
        state.pc = npc
    elif op == 0x94:
        if (imm & MASK32) == 0:
            state.halt("div_by_zero")
            return
        r[d] = ((r[d] & MASK32) % (imm & MASK32)) & MASK32
        state.pc = npc
    elif op == 0x9C:
        if (r[s] & MASK32) == 0:
            state.halt("div_by_zero")
            return
        r[d] = ((r[d] & MASK32) % (r[s] & MASK32)) & MASK32
        state.pc = npc
    elif op == 0xA4:
        r[d] = (r[d] ^ imm) & MASK32
        state.pc = npc
    elif op == 0xAC:
        r[d] = (r[d] ^ r[s]) & MASK32
        state.pc = npc
    elif op == 0xB4:
        r[d] = imm & MASK32
        state.pc = npc
    elif op == 0xBC:
        r[d] = r[s] & MASK32
        state.pc = npc
    elif op == 0xC4:
        sh = imm & 31
        r[d] = (_sign32(r[d]) >> sh) & MASK32
        state.pc = npc
    elif op == 0xCC:
        sh = r[s] & 31
        r[d] = (_sign32(r[d]) >> sh) & MASK32
        state.pc = npc

    elif op == 0x18:
        hi = cfg.lddw_imm_hi.get(inst.pc, 0)
        r[d] = ((hi << 32) | (imm & MASK32)) & MASK64
        state.pc = inst.pc + 2
    elif op in (0x71, 0x69, 0x61, 0x79):
        sizes = {0x71: 1, 0x69: 2, 0x61: 4, 0x79: 8}
        sz = sizes[op]
        addr = (r[s] + off) & MASK64
        val = state.mem_read(addr, sz)
        if val is None:
            state.halt("unmapped_read")
            return
        r[d] = val
        state.pc = npc

    elif op in (0x72, 0x6A, 0x62, 0x7A):
        sizes = {0x72: 1, 0x6A: 2, 0x62: 4, 0x7A: 8}
        sz = sizes[op]
        addr = (r[d] + off) & MASK64
        state.mem_write(addr, sz, imm & ((1 << (sz * 8)) - 1))
        state.pc = npc
    elif op in (0x73, 0x6B, 0x63, 0x7B):
        sizes = {0x73: 1, 0x6B: 2, 0x63: 4, 0x7B: 8}
        sz = sizes[op]
        addr = (r[d] + off) & MASK64
        state.mem_write(addr, sz, r[s] & ((1 << (sz * 8)) - 1))
        state.pc = npc

    elif op == 0x05:
        state.pc = inst.branch_target()
    elif op == 0x15:
        state.pc = inst.branch_target() if r[d] == (_sext_imm32(imm) & MASK64) else npc
    elif op == 0x1D:
        state.pc = inst.branch_target() if r[d] == r[s] else npc
    elif op == 0x25:
        state.pc = inst.branch_target() if r[d] > (_sext_imm32(imm) & MASK64) else npc
    elif op == 0x2D:
        state.pc = inst.branch_target() if r[d] > r[s] else npc
    elif op == 0x35:
        state.pc = inst.branch_target() if r[d] >= (_sext_imm32(imm) & MASK64) else npc
    elif op == 0x3D:
        state.pc = inst.branch_target() if r[d] >= r[s] else npc
    elif op == 0x45:
        state.pc = inst.branch_target() if (r[d] & (_sext_imm32(imm) & MASK64)) != 0 else npc
    elif op == 0x4D:
        state.pc = inst.branch_target() if (r[d] & r[s]) != 0 else npc
    elif op == 0x55:
        state.pc = inst.branch_target() if r[d] != (_sext_imm32(imm) & MASK64) else npc
    elif op == 0x5D:
        state.pc = inst.branch_target() if r[d] != r[s] else npc
    elif op == 0x65:
        state.pc = (
            inst.branch_target() if _sign64(r[d]) > _sign64(_sext_imm32(imm) & MASK64) else npc
        )
    elif op == 0x6D:
        state.pc = inst.branch_target() if _sign64(r[d]) > _sign64(r[s]) else npc
    elif op == 0x75:
        state.pc = (
            inst.branch_target() if _sign64(r[d]) >= _sign64(_sext_imm32(imm) & MASK64) else npc
        )
    elif op == 0x7D:
        state.pc = inst.branch_target() if _sign64(r[d]) >= _sign64(r[s]) else npc
    elif op == 0xA5:
        state.pc = inst.branch_target() if r[d] < (_sext_imm32(imm) & MASK64) else npc
    elif op == 0xAD:
        state.pc = inst.branch_target() if r[d] < r[s] else npc
    elif op == 0xB5:
        state.pc = inst.branch_target() if r[d] <= (_sext_imm32(imm) & MASK64) else npc
    elif op == 0xBD:
        state.pc = inst.branch_target() if r[d] <= r[s] else npc
    elif op == 0xC5:
        state.pc = (
            inst.branch_target() if _sign64(r[d]) < _sign64(_sext_imm32(imm) & MASK64) else npc
        )
    elif op == 0xCD:
        state.pc = inst.branch_target() if _sign64(r[d]) < _sign64(r[s]) else npc
    elif op == 0xD5:
        state.pc = (
            inst.branch_target() if _sign64(r[d]) <= _sign64(_sext_imm32(imm) & MASK64) else npc
        )
    elif op == 0xDD:
        state.pc = inst.branch_target() if _sign64(r[d]) <= _sign64(r[s]) else npc

    elif op == 0x85:
        if s == 1:
            if len(state.call_stack) >= 4:
                state.halt("call_depth")
                return
            state.call_stack.append((npc, r[6], r[7], r[8], r[9], r[10]))
            r[10] = (r[10] - FRAME_SIZE) & MASK64
            state.pc = inst.call_target()
        else:
            h = imm & MASK32
            if h in ABORT_HASHES:
                state.halt("abort")
            elif h in LOG_HASHES:
                r[0] = 0
                state.pc = npc
            elif h == MEMCPY_HASH:
                _do_memcpy(state, r)
                state.pc = npc
            elif h == MEMSET_HASH:
                _do_memset(state, r)
                state.pc = npc
            else:
                state.halt("unknown_syscall")
    elif op == 0x8D:
        h = imm & MASK32
        if h in ABORT_HASHES:
            state.halt("abort")
        elif h in LOG_HASHES:
            r[0] = 0
            state.pc = npc
        else:
            state.halt("unknown_syscall")
    elif op == 0x95:
        if state.call_stack:
            ret_pc, r6, r7, r8, r9, r10_saved = state.call_stack.pop()
            r[6], r[7], r[8], r[9], r[10] = r6, r7, r8, r9, r10_saved
            state.pc = ret_pc
        else:
            state.halt("exit")

    else:
        state.halt(f"unknown_opcode_{op:#x}")


def _do_memcpy(state, r):
    """sol_memcpy_: copy r3 bytes from r2 to r1."""
    n = r[3] & 0xFFFF
    for i in range(n):
        b = state.mem.get((r[2] + i) & MASK64)
        if b is None:
            return
        state.mem[(r[1] + i) & MASK64] = b
    r[0] = 0


def _do_memset(state, r):
    """sol_memset_: set r3 bytes at r1 to r2 & 0xFF."""
    n = r[3] & 0xFFFF
    byte = r[2] & 0xFF
    for i in range(n):
        state.mem[(r[1] + i) & MASK64] = byte
    r[0] = 0
