#!/usr/bin/env python3
"""txwin-discover: statically locate the MTK preloader DAA gate (TXWIN target geometry).

Given an MTK preloader image (partition dump or trimmed GFH blob), this tool:

  1. finds the Thumb-2 function that gates Download Agent verification
     (the "usbdl_vfy_da" equivalent: read global -> cmp #0x11/#0x22
     -> state==0 returns 0 = "verification disabled"),
  2. resolves the literal-pool pointer chain (slot -> ptr -> base -> state),
  3. emits an Antumbra-style `<target>.json` skeleton with every field that
     can be determined statically, leaving USB geometry fields as null.

Usage:
  python3 txwin-discover.py preloader_a.bin [--gfh-off 0x1000] [--out target.json]

The preloader load bias used is the GFH FILE_INFO convention:
  VA = (trimmed_offset) + 0x200f00        (trimmed_offset 0 = GFH "MMM" start)
For a raw partition image whose GFH sits at 0x1000 this becomes:
  VA = (partition_offset - gfh_off) + 0x200f00
"""
import argparse
import json
import struct
import sys
from collections import Counter

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

BIAS = 0x200F00          # GFH FILE_INFO load address (rodin convention)
GFH_DEFAULT = 0x1000     # offset of "MMM" in a raw partition dump
STATE_IMPORTS = {0x11, 0x22}   # DAA/SLA state constants seen in the gate


class Gate:
    __slots__ = ("fn_va", "slot_va", "ptr_val", "log_fn", "derefs", "seen_both")

    def __init__(self, fn_va, slot_va, ptr_val, log_fn, derefs, seen_both=False):
        self.fn_va = fn_va
        self.slot_va = slot_va
        self.ptr_val = ptr_val
        self.log_fn = log_fn
        self.derefs = derefs
        self.seen_both = seen_both


def find_daa_gate(blob: bytes, gfh_off: int) -> Gate | None:
    """Scan a preloader image for the DAA gate function (Thumb-2)."""
    if blob[:3] == b"MMM":
        base_off = 0
    else:
        base_off = gfh_off
    payload = blob[base_off:]
    if payload[:3] != b"MMM":
        raise ValueError("no GFH 'MMM' magic found (wrong --gfh-off?)")

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.skipdata = True

    insns = list(md.disasm(payload, BIAS))
    by = {i.address: i for i in insns}
    fns = sorted(i.address for i in insns
                 if i.mnemonic.startswith("push") and "lr" in i.op_str)

    def fn_of(addr: int):
        c = [f for f in fns if f <= addr]
        return c[-1] if c else None
    # ADR/literal slot addresses:
    #   ldr rD,[pc,#imm]  ->  D = *(align(pc)+imm)
    #   add rD, pc        ->  slot = align(pc_add) + D
    adr_slots = {}   # add-insn address -> slot address
    for i in insns:
        if i.mnemonic == "ldr" and "[pc" in i.op_str:
            try:
                rd = i.op_str.split(",")[0].strip()
                imm = int(i.op_str.split("#")[1].rstrip("]"), 16)
            except Exception:
                continue
            lit_addr = ((i.address + 4) & ~3) + imm
            po = lit_addr - BIAS
            if not (0 <= po + 4 <= len(payload)):
                continue
            d = struct.unpack_from("<I", payload, po)[0]
            nxt = by.get(i.address + 2)
            if nxt and nxt.mnemonic == "add" and "pc" in nxt.op_str:
                rd2 = nxt.op_str.split(",")[0].strip()
                if rd2 == rd:
                    adr_slots[nxt.address] = ((nxt.address + 4) & ~3) + d

    gates = []
    for i in insns:
        if i.mnemonic != "cmp":
            continue
        try:
            imm = int(i.op_str.split("#")[1].split(",")[0], 16)
        except Exception:
            continue
        if imm not in STATE_IMPORTS:
            continue
        a = i.address
        slot_rd = None
        start_addr = None
        add_marker = None
        seen_both = False
        for k in range(1, 13):
            p = by.get(a - 2 * k)
            if p is None:
                break
            if p.mnemonic == "add" and "pc" in p.op_str:
                if p.address in adr_slots and slot_rd is None:
                    slot_rd = p.op_str.split(",")[0].strip()
                    start_addr = adr_slots[p.address]
                    add_marker = p.address
            elif p.mnemonic == "cmp":
                try:
                    pimm = int(p.op_str.split("#")[1].split(",")[0], 16)
                    if pimm in STATE_IMPORTS:
                        seen_both = True
                except Exception:
                    pass
            elif p.mnemonic.startswith("push"):
                break
        if slot_rd is None:
            continue
        derefs = 0
        addr = add_marker + 2
        while addr < a:
            q = by.get(addr)
            if q is None:
                break
            if q.mnemonic == "ldr" and "[" + slot_rd + "]" in q.op_str:
                derefs += 1
            addr += 2
        if derefs < 2:
            continue
        fn = fn_of(a)
        ptr_val = None
        if start_addr is not None:
            po = start_addr - BIAS
            if 0 <= po + 4 <= len(payload):
                ptr_val = struct.unpack_from("<I", payload, po)[0]
        if ptr_val is not None and ptr_val < 0x200000:
            continue
        gates.append(Gate(fn, start_addr, ptr_val, fn, derefs, seen_both))

    if not gates:
        return None
    by_fn = Counter(g.fn_va for g in gates)
    return max(
        gates,
        key=lambda g: (g.seen_both, by_fn[g.fn_va], g.derefs, g.fn_va),
    )


def gen_target_json(g: Gate, meta: dict) -> dict:
    return {
        "name": meta.get("name", "mt6833_unknown"),
        "desc": meta.get(
            "desc",
            "MT6833 (Dimensity 6020) preloader DAA gate located statically; "
            "USB/URB geometry located statically; RX URB identity + fake "
            "URB placement pending live confirmation.",
        ),
        "status": "static-geometry-located",
        "vid": "0x0E8D",
        "pid": "0x2000",
        "daa_state": f"0x{g.slot_va:X} (chain {g.derefs} derefs, "
                     f"static ptr 0x{g.ptr_val:X} if present)",
        "gate_fn": f"0x{g.fn_va:X}",
        "vfy_addr": f"0x{g.log_fn:X}",
        # MT6833 USB geometry (static, from driver RE):
        #   HW base 0x11200000, dev struct 0x279d9c; URB objects are 0x41c
        #   bytes with payload inlined at +0x1c, buf ptr at +0x10, max/actual
        #   length at +0x14/+0x18. Three URB bases come from the global
        #   pointer table at 0x26ddc0+ (0x27a680 / 0x27a718 / 0x27abfc).
        "usb_hw_base": "0x11200000",
        "usb_dev": "0x279d9c",
        "urb_size": "0x41c",
        "buf_off": "0x10",
        "payload_off": "0x1c",
        "len_off": "0x18",
        "maxlen_off": "0x14",
        "data_len": "0x400",
        "urb_candidates": ["0x27a680", "0x27a718", "0x27abfc"],
        "ep_count": 4,
        "ep_stride": "0x1c",
        "hs_packet": 512,
        "ep0_urb": None,
        "in_urb": None,
        "rx_urb": None,
        "ep_array_off": None,
        "fake_urb": None,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("preloader")
    ap.add_argument("--gfh-off", type=lambda s: int(s, 0), default=GFH_DEFAULT)
    ap.add_argument("--out")
    ap.add_argument("--name", default="mt6833_90lite")
    args = ap.parse_args()

    blob = open(args.preloader, "rb").read()
    g = find_daa_gate(blob, args.gfh_off)
    if g is None:
        print("no DAA gate pattern found", file=sys.stderr)
        return 1

    print("DAA gate function VA : 0x%X" % g.fn_va)
    print("slot (pointer object)  : 0x%X" % g.slot_va)
    print("slot static value (ptr): %s" % ("0x%X" % g.ptr_val if g.ptr_val else "RAM (runtime)"))
    print("deref depth to state   : %d" % g.derefs)
    print("seen both 0x11+0x22   : %s" % g.seen_both)

    if args.out:
        target = gen_target_json(g, {"name": args.name, "desc": args.name})
        with open(args.out, "w") as f:
            json.dump(target, f, indent=2)
            f.write("\n")
        print("wrote", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
