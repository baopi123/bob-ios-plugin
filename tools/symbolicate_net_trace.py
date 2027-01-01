#!/usr/bin/env python3
"""Offline symbolicator for [NET-TRACE] logs -> Il2CppDumper script.json / dump.cs (+ optional UnityFramework Mach-O).

Maps ASLR-free frames (`UnityFramework+0xOFFSET`) captured by net_trace_probe.mm
to C# methods (`ScriptMethod` / `dump.cs` RVA) and method-relative offsets,
deduplicates call chains (especially `len=852` / `len=100` on TCP :9036),
and correlates nearby `[NET-TRACE] [EVENT]` / `GiantSDK_nativeOnEvent` / `OnErrorMsg` entries.
"""

from __future__ import annotations

import argparse
import bisect
import json
import os
import re
import struct
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Symbol Tables
# ---------------------------------------------------------------------------

@dataclass
class MethodSym:
    addr: int
    name: str
    signature: str = ""
    source: str = "script.json"


class SymbolResolver:
    def __init__(self, image_base: int = 0, max_method_span: int = 0x20000) -> None:
        self.image_base = image_base
        self.max_method_span = max_method_span
        self.methods: List[MethodSym] = []
        self.method_addrs: List[int] = []
        self.native_syms: List[MethodSym] = []
        self.native_addrs: List[int] = []
        self.sections: List[Tuple[str, int, int]] = []  # (seg.sect, start, end)

    def load_script_json(self, path: str) -> int:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
        raw_list = data.get("ScriptMethod") or data.get("scriptMethod") or []
        loaded = 0
        for entry in raw_list:
            addr_raw = entry.get("Address")
            if addr_raw is None:
                continue
            if isinstance(addr_raw, str):
                addr = int(addr_raw, 16) if addr_raw.lower().startswith("0x") else int(addr_raw)
            else:
                addr = int(addr_raw)
            if addr >= self.image_base:
                addr -= self.image_base
            name = (entry.get("Name") or "").strip()
            sig = (entry.get("Signature") or "").strip()
            if addr > 0 and name:
                self.methods.append(MethodSym(addr=addr, name=name, signature=sig, source="script.json"))
                loaded += 1
        self._rebuild_method_index()
        return loaded

    def load_dump_cs(self, path: str) -> int:
        re_ns = re.compile(r"^//\s*Namespace:\s*(.*)$")
        re_type = re.compile(
            r"^(?:public|internal|private|protected|sealed|abstract|static|partial|\s)*"
            r"(?:class|struct|interface|enum)\s+([A-Za-z0-9_<>`.,]+)"
        )
        re_rva = re.compile(r"//\s*RVA:\s*0x([0-9A-Fa-f]+)\s+Offset:\s*0x([0-9A-Fa-f-]+)")

        cur_ns = ""
        type_stack: List[Tuple[int, str]] = []
        brace_depth = 0
        pending_type: Optional[str] = None
        pending_rva: Optional[int] = None
        existing_addrs = {m.addr for m in self.methods}
        loaded = 0

        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for raw_line in f:
                line = raw_line.strip()
                m_ns = re_ns.match(line)
                if m_ns:
                    cur_ns = m_ns.group(1).strip()
                    continue

                m_rva = re_rva.match(line)
                if m_rva:
                    rva_val = int(m_rva.group(1), 16)
                    if rva_val != 0xFFFFFFFF and rva_val > 0:
                        if rva_val >= self.image_base:
                            rva_val -= self.image_base
                        pending_rva = rva_val
                    else:
                        pending_rva = None
                    continue

                if pending_rva is not None:
                    if not line or line.startswith("[") or line.startswith("//"):
                        continue
                    sig = line.split("{")[0].strip()
                    if sig.endswith(";"):
                        sig = sig[:-1].strip()
                    owner = ""
                    if type_stack:
                        owner = ".".join(t[1] for t in type_stack)
                    if cur_ns and owner:
                        full_owner = f"{cur_ns}.{owner}"
                    else:
                        full_owner = owner or cur_ns
                    mname = f"{full_owner}::{sig}" if full_owner else sig
                    if pending_rva not in existing_addrs:
                        self.methods.append(MethodSym(addr=pending_rva, name=mname, signature=sig, source="dump.cs"))
                        existing_addrs.add(pending_rva)
                        loaded += 1
                    pending_rva = None

                m_type = re_type.match(line)
                if m_type and "(" not in line.split("//")[0]:
                    pending_type = m_type.group(1).split("<")[0]

                opens = line.count("{")
                closes = line.count("}")
                if opens > 0:
                    brace_depth += opens
                    if pending_type is not None:
                        type_stack.append((brace_depth, pending_type))
                        pending_type = None
                if closes > 0:
                    brace_depth = max(0, brace_depth - closes)
                    while type_stack and brace_depth < type_stack[-1][0]:
                        type_stack.pop()

        self._rebuild_method_index()
        return loaded

    def load_macho_binary(self, path: str) -> int:
        with open(path, "rb") as f:
            data = f.read()
        if len(data) < 32:
            return 0
        magic, _cpu, _sub, _ft, ncmds, _scmds, _fl, _res = struct.unpack_from("<IIIIIIII", data, 0)
        if magic != 0xFEEDFACF:
            return 0

        text_vmaddr = 0
        symtab = None
        export_off = 0
        export_size = 0
        objc_classlist = None
        off = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmd == 0x19:  # LC_SEGMENT_64
                segname = data[off + 8 : off + 24].split(b"\x00", 1)[0].decode("ascii", "ignore")
                vmaddr, _vmsize, _foff, _fsz, _mp, _ip, nsects, _sf = struct.unpack_from("<QQQQIIII", data, off + 24)
                if segname == "__TEXT":
                    text_vmaddr = vmaddr
                so = off + 72
                for _ in range(nsects):
                    sectname = data[so : so + 16].split(b"\x00", 1)[0].decode("ascii", "ignore")
                    saddr, ssize, soff = struct.unpack_from("<QQI", data, so + 32)
                    self.sections.append((f"{segname}.{sectname}", saddr - text_vmaddr, saddr - text_vmaddr + ssize))
                    if sectname == "__objc_classlist":
                        objc_classlist = (soff, ssize)
                    so += 80
            elif cmd == 0x2:  # LC_SYMTAB
                symtab = struct.unpack_from("<IIII", data, off + 8)
            elif cmd == 0x80000022:  # LC_DYLD_INFO_ONLY
                _, _, _, _, _, _, _, _, export_off, export_size = struct.unpack_from("<IIIIIIIIII", data, off + 8)
            elif cmd == 0x80000033:  # LC_DYLD_EXPORTS_TRIE
                export_off, export_size = struct.unpack_from("<II", data, off + 8)
            off += cmdsize

        added = 0
        if symtab:
            symoff, nsyms, stroff, strsize = symtab
            strtab = data[stroff : stroff + strsize]
            for i in range(nsyms):
                n_strx, n_type, _n_sect, _n_desc, n_value = struct.unpack_from("<IBBHQ", data, symoff + i * 16)
                if n_value == 0 or (n_type & 0xE0) != 0 or (n_type & 0x0E) != 0x0E:
                    continue
                end = strtab.find(b"\x00", n_strx)
                sname = strtab[n_strx:end].decode("utf-8", errors="replace")
                if sname and n_value >= text_vmaddr:
                    self.native_syms.append(MethodSym(addr=n_value - text_vmaddr, name=sname, source="symtab"))
                    added += 1

        if export_off and export_size:
            trie = data[export_off : export_off + export_size]

            def read_uleb(buf: bytes, pos: int) -> Tuple[int, int]:
                res, shift = 0, 0
                while pos < len(buf):
                    b = buf[pos]
                    pos += 1
                    res |= (b & 0x7F) << shift
                    if (b & 0x80) == 0:
                        break
                    shift += 7
                return res, pos

            def walk(pos: int, prefix: str) -> None:
                nonlocal added
                tsize, pos = read_uleb(trie, pos)
                if tsize != 0:
                    _flags, p2 = read_uleb(trie, pos)
                    if (_flags & 0x08) == 0 and (_flags & 0x03) == 0:
                        addr, _ = read_uleb(trie, p2)
                        if addr > 0:
                            self.native_syms.append(MethodSym(addr=addr, name=prefix, source="exports"))
                            added += 1
                pos += tsize
                if pos >= len(trie):
                    return
                nchild = trie[pos]
                pos += 1
                for _ in range(nchild):
                    end = trie.find(b"\x00", pos)
                    if end < 0:
                        break
                    edge = trie[pos:end].decode("utf-8", errors="replace")
                    coff, pos = read_uleb(trie, end + 1)
                    walk(coff, prefix + edge)

            walk(0, "")

        if objc_classlist:
            def ptr_off(q: int) -> int:
                if q == 0:
                    return 0
                if q < len(data):
                    return q
                low = q & 0xFFFFFFFF
                return low if low < len(data) else 0

            cl_off, cl_sz = objc_classlist
            for p in range(cl_off, cl_off + cl_sz, 8):
                cls_off = ptr_off(struct.unpack_from("<Q", data, p)[0])
                if not cls_off or cls_off + 40 > len(data):
                    continue
                for kind, c_off in (("-", cls_off), ("+", ptr_off(struct.unpack_from("<Q", data, cls_off)[0]))):
                    if not c_off or c_off + 40 > len(data):
                        continue
                    ro_off = ptr_off(struct.unpack_from("<Q", data, c_off + 32)[0] & ~0x7)
                    if not ro_off or ro_off + 72 > len(data):
                        continue
                    name_off = ptr_off(struct.unpack_from("<Q", data, ro_off + 24)[0])
                    if not name_off:
                        continue
                    cname = data[name_off : name_off + 96].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    bm_off = ptr_off(struct.unpack_from("<Q", data, ro_off + 32)[0])
                    if not bm_off or bm_off + 8 > len(data):
                        continue
                    entsize_flags, cnt = struct.unpack_from("<II", data, bm_off)
                    entsize = entsize_flags & 0xFFFF
                    if entsize < 24 or (entsize_flags & 0x80000000) != 0:
                        continue
                    for j in range(cnt):
                        mo = bm_off + 8 + j * entsize
                        if mo + 24 > len(data):
                            break
                        mq, _tq, iq = struct.unpack_from("<QQQ", data, mo)
                        moff = ptr_off(mq)
                        imp = ptr_off(iq)
                        if not moff or not imp:
                            continue
                        mname = data[moff : moff + 128].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                        self.native_syms.append(MethodSym(addr=imp, name=f"{kind}[{cname} {mname}]", source="objc"))
                        added += 1

        self.native_syms.sort(key=lambda m: m.addr)
        self.native_addrs = [m.addr for m in self.native_syms]
        return added

    def _rebuild_method_index(self) -> None:
        self.methods.sort(key=lambda m: (m.addr, 0 if m.source == "script.json" else 1))
        self.method_addrs = [m.addr for m in self.methods]

    def section_of(self, offset: int) -> Optional[str]:
        for name, s, e in self.sections:
            if s <= offset < e:
                return name
        return None

    def resolve_offset(self, offset: int) -> str:
        sect = self.section_of(offset)
        in_il2cpp = (sect == "__TEXT.il2cpp") if sect else True

        if self.methods and in_il2cpp:
            idx = bisect.bisect_right(self.method_addrs, offset) - 1
            if idx >= 0:
                m = self.methods[idx]
                delta = offset - m.addr
                if delta <= self.max_method_span:
                    return f"{m.name} + 0x{delta:x} ({m.source} @ 0x{m.addr:x})"

        if self.native_syms:
            idx = bisect.bisect_right(self.native_addrs, offset) - 1
            if idx >= 0:
                m = self.native_syms[idx]
                delta = offset - m.addr
                if delta <= 0x20000:
                    return f"[native:{m.source}] {m.name} + 0x{delta:x} (@ 0x{m.addr:x})"

        if self.methods:
            idx = bisect.bisect_right(self.method_addrs, offset) - 1
            if idx >= 0:
                m = self.methods[idx]
                delta = offset - m.addr
                tag = f"sect={sect}, " if sect else ""
                if delta <= self.max_method_span:
                    return f"[{tag}{m.source}] {m.name} + 0x{delta:x}"
                return f"[{tag}unmapped; nearest={m.name} + 0x{delta:x}]"

        return f"[{sect}]" if sect else "[unmapped]"


# ---------------------------------------------------------------------------
# Log Parser
# ---------------------------------------------------------------------------

@dataclass
class TraceEvent:
    seq: int
    rel_s: Optional[float]
    wall_time: str
    tag: str
    api: str
    fd: int
    peer: str
    length: int
    ret: int
    err: int
    head64: str
    line_no: int
    frames: List[str] = field(default_factory=list)


@dataclass
class CorrelatedEvent:
    line_no: int
    wall_time: str
    sec_of_day: Optional[float]
    kind: str
    text: str


RE_TRACE_HDR = re.compile(
    r"\[NET-TRACE\]\s*#(\d+)\s+\+([0-9.]+)s\s+\(([^)]+)\)\s+\[([^\]]+)\]\s+"
    r"api=(\S+)\s+fd=(-?\d+)\s+peer=(\S+)\s+len=(\d+)\s+ret=(-?\d+)\s+err=(-?\d+)\s+head64=(\S+)"
)
RE_TRACE_BT = re.compile(r"\[NET-TRACE\]\s*#(\d+)\s+bt\([^)]*\):\s*(.+)$")
RE_NET_EVENT = re.compile(r"\[NET-TRACE\]\s*\[EVENT\]\s*(#\d+\s+\+[0-9.]+s\s+\(([^)]+)\)\s+.*)$")
RE_STDERR_LINE = re.compile(r"^(?:(\d{2}:\d{2}:\d{2})\s+\[BOB-LOG\]\s*)?(?:\[STDERR\]\s*)?(?:\d{4}-\d{2}-\d{2}\s+(\d{2}:\d{2}:\d{2}\.\d+)\s+balls\[[^\]]+\]\s*)?(.*)$")
RE_FRAME = re.compile(r"^([^+(\s]+)\+0x([0-9A-Fa-f]+)(?:\(([^)]*)\))?$")


def parse_wall_seconds(ts: str) -> Optional[float]:
    m = re.match(r"^(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?$", ts.strip())
    if not m:
        return None
    h, mn, s = int(m.group(1)), int(m.group(2)), int(m.group(3))
    frac = float(f"0.{m.group(4)}") if m.group(4) else 0.0
    return h * 3600.0 + mn * 60.0 + s + frac


def parse_log(log_path: str) -> Tuple[List[TraceEvent], List[CorrelatedEvent]]:
    traces_by_seq: Dict[int, TraceEvent] = {}
    traces_order: List[TraceEvent] = []
    events: List[CorrelatedEvent] = []

    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line_no, raw in enumerate(f, 1):
            line = raw.rstrip("\r\n")

            m_hdr = RE_TRACE_HDR.search(line)
            if m_hdr:
                seq = int(m_hdr.group(1))
                ev = TraceEvent(
                    seq=seq,
                    rel_s=float(m_hdr.group(2)),
                    wall_time=m_hdr.group(3),
                    tag=m_hdr.group(4),
                    api=m_hdr.group(5),
                    fd=int(m_hdr.group(6)),
                    peer=m_hdr.group(7),
                    length=int(m_hdr.group(8)),
                    ret=int(m_hdr.group(9)),
                    err=int(m_hdr.group(10)),
                    head64=m_hdr.group(11),
                    line_no=line_no,
                )
                traces_by_seq[seq] = ev
                traces_order.append(ev)
                continue

            m_bt = RE_TRACE_BT.search(line)
            if m_bt:
                seq = int(m_bt.group(1))
                ev = traces_by_seq.get(seq)
                if ev is not None:
                    parts = [p.strip() for p in m_bt.group(2).split(" <- ") if p.strip()]
                    ev.frames.extend(parts)
                continue

            m_nev = RE_NET_EVENT.search(line)
            if m_nev:
                wall = m_nev.group(2)
                events.append(
                    CorrelatedEvent(
                        line_no=line_no,
                        wall_time=wall,
                        sec_of_day=parse_wall_seconds(wall),
                        kind="EVENT",
                        text=m_nev.group(1).strip(),
                    )
                )
                continue

            if "GiantSDK_nativeOnEvent" in line or "OnErrorMsg:" in line or "[NET-TRACE] [EVENT-INIT]" in line:
                m_st = RE_STDERR_LINE.match(line)
                wall = ""
                body = line
                if m_st:
                    wall = m_st.group(2) or m_st.group(1) or ""
                    body = m_st.group(3) or line
                kind = "ERROR_MSG" if "OnErrorMsg:" in line else ("EVENT_INIT" if "[EVENT-INIT]" in line else "NATIVE_EVENT")
                events.append(
                    CorrelatedEvent(
                        line_no=line_no,
                        wall_time=wall,
                        sec_of_day=parse_wall_seconds(wall) if wall else None,
                        kind=kind,
                        text=body.strip(),
                    )
                )

    return traces_order, events


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def parse_len_filter(vals: Optional[List[str]]) -> Optional[set]:
    if not vals:
        return None
    out = set()
    for v in vals:
        for part in v.split(","):
            part = part.strip()
            if part:
                out.add(int(part))
    return out


def format_frame(raw_frame: str, target_image: str, resolver: SymbolResolver) -> Tuple[str, str]:
    m = RE_FRAME.match(raw_frame.strip())
    if not m:
        return raw_frame, ""
    img = m.group(1)
    off = int(m.group(2), 16)
    sym_hint = m.group(3) or ""
    if img.lower() == target_image.lower():
        resolved = resolver.resolve_offset(off)
        return f"{img}+0x{off:x}", resolved
    hint_str = f" ({sym_hint})" if sym_hint else ""
    return f"{img}+0x{off:x}{hint_str}", ""


def main() -> int:
    ap = argparse.ArgumentParser(description="Symbolicate [NET-TRACE] UnityFramework+0xOFFSET stacks with Il2CppDumper outputs")
    ap.add_argument("--log", required=True, help="Path to exported bob_dbg.log")
    ap.add_argument("--script-json", default="", help="Path to Il2CppDumper script.json")
    ap.add_argument("--dump-cs", default="", help="Path to Il2CppDumper dump.cs")
    ap.add_argument("--binary", default="", help="Optional path to decrypted UnityFramework Mach-O for native/ObjC frames")
    ap.add_argument("--image", default="UnityFramework", help="Target image name to resolve (default: UnityFramework)")
    ap.add_argument("--image-base", default="0x0", help="Optional base subtracted from script.json / dump.cs addresses (hex/dec)")
    ap.add_argument("--max-method-span", default="0x20000", help="Max byte distance from method start (default: 0x20000)")
    ap.add_argument("--only-len", action="append", help="Filter packet lengths (e.g. --only-len 852 --only-len 100 or 852,100)")
    ap.add_argument("--min-len", type=int, default=0, help="Filter packets with len >= min-len (default: 0)")
    ap.add_argument("--context-sec", type=float, default=1.0, help="Seconds window around each packet to print nearby events (default: 1.0)")
    ap.add_argument("--unique-only", action="store_true", help="Print only deduplicated unique call stacks")
    args = ap.parse_args()

    img_base = int(args.image_base, 16) if str(args.image_base).lower().startswith("0x") else int(args.image_base)
    max_span = int(args.max_method_span, 16) if str(args.max_method_span).lower().startswith("0x") else int(args.max_method_span)

    resolver = SymbolResolver(image_base=img_base, max_method_span=max_span)
    if args.script_json:
        n = resolver.load_script_json(args.script_json)
        print(f"[INIT] Loaded {n} methods from script.json: {args.script_json}")
    if args.dump_cs:
        n = resolver.load_dump_cs(args.dump_cs)
        print(f"[INIT] Loaded {n} additional methods from dump.cs: {args.dump_cs}")
    if args.binary:
        n = resolver.load_macho_binary(args.binary)
        print(f"[INIT] Loaded {n} native/ObjC symbols ({len(resolver.sections)} sections) from Mach-O: {args.binary}")

    traces, corr_events = parse_log(args.log)
    only_lens = parse_len_filter(args.only_len)
    filtered = [
        t for t in traces
        if t.length >= args.min_len and (only_lens is None or t.length in only_lens)
    ]
    print(f"[INIT] Parsed {len(traces)} [NET-TRACE] records ({len(filtered)} matched filter), {len(corr_events)} correlated log events\n")

    if not filtered:
        print("No matching [NET-TRACE] records found in log.")
        return 0

    # Group identical call chains by (len, tuple(resolved target frames / raw frames))
    groups: Dict[Tuple[int, Tuple[str, ...]], List[TraceEvent]] = defaultdict(list)
    for t in filtered:
        sig_key = tuple(t.frames)
        groups[(t.length, sig_key)].append(t)

    # Sort priority lengths first (852, 100), then descending hit count
    def group_sort_key(kv: Tuple[Tuple[int, Tuple[str, ...]], List[TraceEvent]]) -> Tuple[int, int, int]:
        (plen, _), hits = kv
        prio = 0 if plen == 852 else (1 if plen == 100 else 2)
        return (prio, -len(hits), -plen)

    print("=" * 88)
    print("UNIQUE CALL STACK SUMMARY (Grouped by len + call chain)")
    print("=" * 88)
    for gid, ((plen, frames), hits) in enumerate(sorted(groups.items(), key=group_sort_key), 1):
        sample = hits[0]
        tag = f"LEN{plen}" if plen in (852, 100) else sample.tag
        print(f"\n[Chain #{gid}] len={plen} [{tag}] hits={len(hits)} api={sample.api} peer={sample.peer}")
        times_preview = ", ".join(f"#{h.seq}@{h.wall_time}" for h in hits[:8])
        if len(hits) > 8:
            times_preview += f", ... (+{len(hits) - 8} more)"
        print(f"  Occurrences: {times_preview}")
        print(f"  Sample head64: {sample.head64}")
        if not frames:
            print("  Call Stack: (none captured)")
        else:
            print("  Call Stack (frame 0 = innermost caller -> outer):")
            for idx, fr in enumerate(frames):
                raw_s, sym_s = format_frame(fr, args.image, resolver)
                if sym_s:
                    print(f"    [{idx:02d}] {raw_s:30s} -> {sym_s}")
                else:
                    print(f"    [{idx:02d}] {raw_s}")

    if not args.unique_only:
        print("\n" + "=" * 88)
        print("TIMELINE & NEARBY EVENT CORRELATION")
        print("=" * 88)
        for t in filtered:
            t_sec = parse_wall_seconds(t.wall_time)
            print(
                f"\n[#{t.seq}] L{t.line_no} {t.wall_time} (+{t.rel_s:.3f}s) [{t.tag}] "
                f"{t.api} fd={t.fd} peer={t.peer} len={t.length} ret={t.ret} err={t.err}"
            )
            print(f"  head64={t.head64}")
            for idx, fr in enumerate(t.frames[:12]):
                raw_s, sym_s = format_frame(fr, args.image, resolver)
                if sym_s:
                    print(f"  frame[{idx:02d}] {raw_s:28s} -> {sym_s}")
            if len(t.frames) > 12:
                print(f"  ... ({len(t.frames) - 12} more frames, see Summary above)")

            if t_sec is not None and corr_events:
                nearby = []
                for cev in corr_events:
                    if cev.sec_of_day is not None:
                        dt = cev.sec_of_day - t_sec
                        # Handle midnight wrap cleanly
                        if dt > 43200.0:
                            dt -= 86400.0
                        elif dt < -43200.0:
                            dt += 86400.0
                        if abs(dt) <= args.context_sec:
                            nearby.append((dt, cev))
                    elif abs(cev.line_no - t.line_no) <= 15:
                        nearby.append((0.0, cev))
                for dt, cev in nearby[:10]:
                    print(f"  {dt:+6.3f}s [{cev.kind}] {cev.text}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
