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
    def __init__(self, image_base: int = 0, max_method_span: int = 0x20000, max_native_span: int = 0x800) -> None:
        self.image_base = image_base
        self.max_method_span = max_method_span
        self.max_native_span = max_native_span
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
                if delta <= self.max_native_span:
                    return f"[native:{m.source}] {m.name} + 0x{delta:x} (@ 0x{m.addr:x})"
                if not in_il2cpp:
                    nxt = self.native_syms[idx + 1] if (idx + 1) < len(self.native_syms) else None
                    nxt_desc = f"{nxt.name}@0x{nxt.addr:x}" if nxt else "EOF"
                    sec_tag = f"{sect} " if sect else ""
                    return f"[{sec_tag}unexported_cpp between {m.name}@0x{m.addr:x} .. {nxt_desc}]"

        if self.methods and (in_il2cpp or not self.sections):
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
class SessionInfo:
    session_id: int
    start_line: int
    end_line: int
    start_wall: str = ""
    end_wall: str = ""
    pid: str = ""
    markers: List[str] = field(default_factory=list)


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
    session_id: int = 1


@dataclass
class CorrelatedEvent:
    line_no: int
    wall_time: str
    sec_of_day: Optional[float]
    kind: str
    text: str
    session_id: int = 1


@dataclass
class EnqueueEvent:
    kind: str  # "RPC-ENQ", "TCP-ENQ", or "UDP-ENQ"
    seq: int
    rel_s: Optional[float]
    wall_time: str
    tag: str
    main_cmd: str
    sub_cmd: str
    ui_seq: str
    raw_len: int
    wire_est: int
    ret: int
    plain64: str
    ascii_preview: str
    line_no: int
    cs_frames: List[str] = field(default_factory=list)
    bt_frames: List[str] = field(default_factory=list)
    session_id: int = 1


@dataclass
class ResponseEvent:
    kind: str  # "RPC-RESP" or "UDP-RESP"
    seq: int
    rel_s: Optional[float]
    wall_time: str
    target_id: str   # seqId (hex) for RPC-RESP, inst (hex) for UDP-RESP
    meta: str        # flag=0x.. for RPC-RESP, skipShort=.. for UDP-RESP
    length: int
    ret: int
    plain64: str
    ascii_preview: str
    line_no: int
    session_id: int = 1


@dataclass
class UdpConnEvent:
    seq: int
    rel_s: Optional[float]
    wall_time: str
    addr: str
    port: int
    inst: str
    line_no: int
    session_id: int = 1


RE_TRACE_HDR = re.compile(
    r"\[NET-TRACE\]\s*#(\d+)\s+\+([0-9.]+)s\s+\(([^)]+)\)\s+\[([^\]]+)\]\s+"
    r"api=(\S+)\s+fd=(-?\d+)\s+peer=(\S+)\s+len=(\d+)\s+ret=(-?\d+)\s+err=(-?\d+)\s+head64=(\S+)"
)
RE_TRACE_BT = re.compile(r"\[NET-TRACE\]\s*#(\d+)\s+bt\([^)]*\):\s*(.+)$")
RE_RPC_ENQ = re.compile(
    r"\[NET-TRACE\]\s*\[RPC-ENQ\]\s*#(\d+)\s+\+([0-9.]+)s\s+\(([^)]+)\)\s+\[([^\]]+)\]\s+"
    r"main=(\S+)\s+sub=(\S+)\s+seq=(\S+)\s+rawLen=(\d+)\s+wireEst=(\d+)\s+ret=(-?\d+)\s+plain64=(\S+)\s+ascii=\"(.*)\"$"
)
RE_RPC_CS = re.compile(r"\[NET-TRACE\]\s*\[RPC-CS\]\s*#(\d+)\s+cs\([^)]*\):\s*(.+)$")
RE_RPC_BT = re.compile(r"\[NET-TRACE\]\s*\[RPC-BT\]\s*#(\d+)\s+bt\([^)]*\):\s*(.+)$")
RE_RPC_TEL = re.compile(
    r"\[NET-TRACE\]\s*\[RPC-TEL\]\s*#(\d+)\s+\+([0-9.]+)s\s+\(([^)]+)\)\s+"
    r"telCount=(\d+)\s+main=(\S+)\s+sub=(\S+)\s+seq=(\S+)\s+rawLen=(\d+)\s+wireEst=(\d+)\s+ret=(-?\d+)"
)
RE_RPC_RESP = re.compile(
    r"\[NET-TRACE\]\s*\[RPC-RESP\]\s*#(\d+)\s+\+([0-9.]+)s\s+\(([^)]+)\)\s+"
    r"seqId=(\S+)\s+flag=(\S+)\s+iLen=(\d+)\s+ret=(-?\d+)\s+plain64=(\S+)\s+ascii=\"(.*)\"$"
)
RE_TCP_ENQ = re.compile(
    r"\[NET-TRACE\]\s*\[TCP-ENQ\]\s*#(\d+)\s+\+([0-9.]+)s\s+\(([^)]+)\)\s+"
    r"inst=(\S+)\s+len=(\d+)\s+flag=(\S+)\s+ret=(-?\d+)\s+plain64=(\S+)\s+ascii=\"(.*)\"$"
)
RE_TCP_CS = re.compile(r"\[NET-TRACE\]\s*\[TCP-CS\]\s*#(\d+)\s+cs\([^)]*\):\s*(.+)$")
RE_UDP_CONN = re.compile(
    r"\[NET-TRACE\]\s*\[UDP-CONN\]\s*#(\d+)\s+\+([0-9.]+)s\s+\(([^)]+)\)\s+"
    r"addr=(\S+)\s+port=(\d+)\s+inst=(\S+)"
)
RE_UDP_ENQ = re.compile(
    r"\[NET-TRACE\]\s*\[UDP-ENQ\]\s*#(\d+)\s+\+([0-9.]+)s\s+\(([^)]+)\)\s+"
    r"inst=(\S+)\s+msg=(\S+)\s+len=(\d+)\s+rel=(\d+)\s+ret=(-?\d+)\s+plain64=(\S+)\s+ascii=\"(.*)\"$"
)
RE_UDP_CS = re.compile(r"\[NET-TRACE\]\s*\[UDP-CS\]\s*#(\d+)\s+cs\([^)]*\):\s*(.+)$")
RE_UDP_RESP = re.compile(
    r"\[NET-TRACE\]\s*\[UDP-RESP\]\s*#(\d+)\s+\+([0-9.]+)s\s+\(([^)]+)\)\s+"
    r"inst=(\S+)\s+len=(\d+)\s+ret=(-?\d+)\s+skipShort=(\d+)\s+plain64=(\S+)\s+ascii=\"(.*)\"$"
)
RE_UDP_OPT = re.compile(
    r"\[NET-TRACE\]\s*\[UDP-OPT\]\s*#(\d+)\s+\+([0-9.]+)s\s+\(([^)]+)\)\s+(.+)$"
)
RE_UDP_OPT_CS = re.compile(r"\[NET-TRACE\]\s*\[UDP-OPT-CS\]\s*#(\d+)\s+cs\([^)]*\):\s*(.+)$")
RE_NET_EVENT = re.compile(r"\[NET-TRACE\]\s*\[EVENT\]\s*(#\d+\s+\+[0-9.]+s\s+\(([^)]+)\)\s+.*)$")
RE_STDERR_LINE = re.compile(r"^(?:(\d{2}:\d{2}:\d{2})\s+\[BOB-LOG\]\s*)?(?:\[STDERR\]\s*)?(?:\d{4}-\d{2}-\d{2}\s+(\d{2}:\d{2}:\d{2}\.\d+)\s+balls\[[^\]]+\]\s*)?(.*)$")
RE_FRAME = re.compile(r"^([^+(\s]+)\+0x([0-9A-Fa-f]+)(?:\(([^)]*)\))?$")
RE_BALLS_PID = re.compile(r"(?:balls\[(\d+):\d+\]|^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\s+(\d+)\s+\d+\s+[A-Z]\s)")
RE_LINE_WALL = re.compile(r"^(?:(\d{2}:\d{2}:\d{2})\s+\[BOB-LOG\]|\d{4}-\d{2}-\d{2}\s+(\d{2}:\d{2}:\d{2}\.\d+)|\d{2}-\d{2}\s+(\d{2}:\d{2}:\d{2}\.\d+)\s+\d+\s+\d+)")
RE_BOOT_BANNER = re.compile(
    r"(?:L1 env guards active|bob_plugin\s+[^\n]*loaded|\[NET-TRACE\]\s*socket hooks active|---------\s*beginning of)"
)


def parse_wall_seconds(ts: str) -> Optional[float]:
    m = re.match(r"^(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?$", ts.strip())
    if not m:
        return None
    h, mn, s = int(m.group(1)), int(m.group(2)), int(m.group(3))
    frac = float(f"0.{m.group(4)}") if m.group(4) else 0.0
    return h * 3600.0 + mn * 60.0 + s + frac


def _is_non_midnight_backwards(prev_sec: Optional[float], cur_sec: Optional[float]) -> bool:
    if prev_sec is None or cur_sec is None:
        return False
    if cur_sec + 60.0 < prev_sec and (prev_sec - cur_sec) < 80000.0:
        return True
    return False


def parse_log_full(
    log_path: str,
) -> Tuple[List[TraceEvent], List[EnqueueEvent], List[ResponseEvent], List[UdpConnEvent], List[CorrelatedEvent], List[SessionInfo]]:
    traces_by_key: Dict[Tuple[int, int], TraceEvent] = {}
    traces_order: List[TraceEvent] = []
    rpc_by_key: Dict[Tuple[int, int], EnqueueEvent] = {}
    tcp_by_key: Dict[Tuple[int, int], EnqueueEvent] = {}
    udp_by_key: Dict[Tuple[int, int], EnqueueEvent] = {}
    enqueues_order: List[EnqueueEvent] = []
    responses_order: List[ResponseEvent] = []
    udp_conns_order: List[UdpConnEvent] = []
    events: List[CorrelatedEvent] = []
    sessions: List[SessionInfo] = []

    cur_sess = SessionInfo(session_id=1, start_line=1, end_line=1)
    sessions.append(cur_sess)
    prev_line_sec: Optional[float] = None
    prev_rel_s: Optional[float] = None
    saw_any_content = False
    cur_sess_banner_keys = set()

    def open_new_session(line_no: int, wall: str, marker: str, new_pid: str = "") -> None:
        nonlocal cur_sess, prev_rel_s
        if not saw_any_content:
            if wall and not cur_sess.start_wall:
                cur_sess.start_wall = wall
            if new_pid and not cur_sess.pid:
                cur_sess.pid = new_pid
            if marker and marker not in cur_sess.markers:
                cur_sess.markers.append(marker)
            return
        cur_sess = SessionInfo(
            session_id=len(sessions) + 1,
            start_line=line_no,
            end_line=line_no,
            start_wall=wall,
            end_wall=wall,
            pid=new_pid,
            markers=[marker] if marker else [],
        )
        sessions.append(cur_sess)
        prev_rel_s = None
        cur_sess_banner_keys.clear()

    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line_no, raw in enumerate(f, 1):
            line = raw.rstrip("\r\n")
            if not line.strip():
                cur_sess.end_line = line_no
                continue

            line_wall = ""
            mw = RE_LINE_WALL.match(line)
            if mw:
                line_wall = mw.group(3) or mw.group(2) or mw.group(1) or ""
            line_sec = parse_wall_seconds(line_wall) if line_wall else None

            mpid = RE_BALLS_PID.search(line)
            line_pid = (mpid.group(1) or mpid.group(2) or "") if mpid else ""

            m_boot = RE_BOOT_BANNER.search(line)
            if m_boot:
                banner_txt = m_boot.group(0)
                if "L1 env" in banner_txt:
                    banner_key = "L1_ENV"
                elif "socket hooks active" in banner_txt:
                    banner_key = "SOCK_HOOKS"
                elif "loaded" in banner_txt:
                    banner_key = "PLUGIN_LOADED"
                else:
                    banner_key = "LOGCAT_BEGIN"
                cur_start_sec = parse_wall_seconds(cur_sess.start_wall) if cur_sess.start_wall else None
                time_far = (
                    line_sec is not None
                    and cur_start_sec is not None
                    and abs(line_sec - cur_start_sec) > 15.0
                )
                if saw_any_content and (
                    banner_key in cur_sess_banner_keys
                    or time_far
                    or (line_no - cur_sess.start_line) > 40
                    or (line_pid and cur_sess.pid and line_pid != cur_sess.pid)
                    or _is_non_midnight_backwards(prev_line_sec, line_sec)
                ):
                    open_new_session(line_no, line_wall, banner_txt, line_pid)
                else:
                    if banner_txt not in cur_sess.markers:
                        cur_sess.markers.append(banner_txt)
                cur_sess_banner_keys.add(banner_key)
            elif line_pid and cur_sess.pid and line_pid != cur_sess.pid:
                open_new_session(line_no, line_wall, f"pid_change:{cur_sess.pid}->{line_pid}", line_pid)
            elif _is_non_midnight_backwards(prev_line_sec, line_sec) and (line_no - cur_sess.start_line) > 5:
                open_new_session(line_no, line_wall, "wall_clock_rewind", line_pid)

            saw_any_content = True
            cur_sess.end_line = line_no
            if line_wall:
                if not cur_sess.start_wall:
                    cur_sess.start_wall = line_wall
                cur_sess.end_wall = line_wall
            if line_pid and not cur_sess.pid:
                cur_sess.pid = line_pid
            if line_sec is not None:
                prev_line_sec = line_sec

            sid = cur_sess.session_id

            m_hdr = RE_TRACE_HDR.search(line)
            if m_hdr:
                seq = int(m_hdr.group(1))
                rel_s = float(m_hdr.group(2))
                if prev_rel_s is not None and (rel_s + 5.0) < prev_rel_s and (line_no - cur_sess.start_line) > 5:
                    open_new_session(line_no, m_hdr.group(3), "rel_clock_reset", line_pid)
                    sid = cur_sess.session_id
                prev_rel_s = rel_s
                ev = TraceEvent(
                    seq=seq,
                    rel_s=rel_s,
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
                    session_id=sid,
                )
                traces_by_key[(sid, seq)] = ev
                traces_order.append(ev)
                continue

            m_bt = RE_TRACE_BT.search(line)
            if m_bt:
                seq = int(m_bt.group(1))
                ev = traces_by_key.get((sid, seq))
                if ev is not None:
                    parts = [p.strip() for p in m_bt.group(2).split(" <- ") if p.strip()]
                    ev.frames.extend(parts)
                continue

            m_rpc = RE_RPC_ENQ.search(line)
            if m_rpc:
                seq = int(m_rpc.group(1))
                rel_s = float(m_rpc.group(2))
                enq = EnqueueEvent(
                    kind="RPC-ENQ",
                    seq=seq,
                    rel_s=rel_s,
                    wall_time=m_rpc.group(3),
                    tag=m_rpc.group(4),
                    main_cmd=m_rpc.group(5),
                    sub_cmd=m_rpc.group(6),
                    ui_seq=m_rpc.group(7),
                    raw_len=int(m_rpc.group(8)),
                    wire_est=int(m_rpc.group(9)),
                    ret=int(m_rpc.group(10)),
                    plain64=m_rpc.group(11),
                    ascii_preview=m_rpc.group(12),
                    line_no=line_no,
                    session_id=sid,
                )
                rpc_by_key[(sid, seq)] = enq
                enqueues_order.append(enq)
                continue

            m_rcs = RE_RPC_CS.search(line)
            if m_rcs:
                enq = rpc_by_key.get((sid, int(m_rcs.group(1))))
                if enq is not None:
                    enq.cs_frames.extend([p.strip() for p in m_rcs.group(2).split(" <- ") if p.strip()])
                continue

            m_rbt = RE_RPC_BT.search(line)
            if m_rbt:
                enq = rpc_by_key.get((sid, int(m_rbt.group(1))))
                if enq is not None:
                    enq.bt_frames.extend([p.strip() for p in m_rbt.group(2).split(" <- ") if p.strip()])
                continue

            m_rtel = RE_RPC_TEL.search(line)
            if m_rtel:
                wall = m_rtel.group(3)
                events.append(
                    CorrelatedEvent(
                        line_no=line_no,
                        wall_time=wall,
                        sec_of_day=parse_wall_seconds(wall),
                        kind="RPC_TEL",
                        text=f"#{m_rtel.group(1)} telCount={m_rtel.group(4)} main={m_rtel.group(5)} sub={m_rtel.group(6)} seq={m_rtel.group(7)} rawLen={m_rtel.group(8)} wireEst={m_rtel.group(9)}",
                        session_id=sid,
                    )
                )
                continue

            m_rresp = RE_RPC_RESP.search(line)
            if m_rresp:
                resp = ResponseEvent(
                    kind="RPC-RESP",
                    seq=int(m_rresp.group(1)),
                    rel_s=float(m_rresp.group(2)),
                    wall_time=m_rresp.group(3),
                    target_id=m_rresp.group(4),
                    meta=f"flag={m_rresp.group(5)}",
                    length=int(m_rresp.group(6)),
                    ret=int(m_rresp.group(7)),
                    plain64=m_rresp.group(8),
                    ascii_preview=m_rresp.group(9),
                    line_no=line_no,
                    session_id=sid,
                )
                responses_order.append(resp)
                events.append(
                    CorrelatedEvent(
                        line_no=line_no,
                        wall_time=resp.wall_time,
                        sec_of_day=parse_wall_seconds(resp.wall_time),
                        kind="RPC_RESP",
                        text=f"#{resp.seq} seqId={resp.target_id} {resp.meta} len={resp.length} ret={resp.ret} ascii=\"{resp.ascii_preview[:60]}\"",
                        session_id=sid,
                    )
                )
                continue

            m_tcp = RE_TCP_ENQ.search(line)
            if m_tcp:
                seq = int(m_tcp.group(1))
                enq = EnqueueEvent(
                    kind="TCP-ENQ",
                    seq=seq,
                    rel_s=float(m_tcp.group(2)),
                    wall_time=m_tcp.group(3),
                    tag="TCP",
                    main_cmd=m_tcp.group(6),
                    sub_cmd=m_tcp.group(4),
                    ui_seq="-",
                    raw_len=int(m_tcp.group(5)),
                    wire_est=int(m_tcp.group(5)),
                    ret=int(m_tcp.group(7)),
                    plain64=m_tcp.group(8),
                    ascii_preview=m_tcp.group(9),
                    line_no=line_no,
                    session_id=sid,
                )
                tcp_by_key[(sid, seq)] = enq
                enqueues_order.append(enq)
                continue

            m_tcs = RE_TCP_CS.search(line)
            if m_tcs:
                enq = tcp_by_key.get((sid, int(m_tcs.group(1))))
                if enq is not None:
                    enq.cs_frames.extend([p.strip() for p in m_tcs.group(2).split(" <- ") if p.strip()])
                continue

            m_uconn = RE_UDP_CONN.search(line)
            if m_uconn:
                uc = UdpConnEvent(
                    seq=int(m_uconn.group(1)),
                    rel_s=float(m_uconn.group(2)),
                    wall_time=m_uconn.group(3),
                    addr=m_uconn.group(4),
                    port=int(m_uconn.group(5)),
                    inst=m_uconn.group(6),
                    line_no=line_no,
                    session_id=sid,
                )
                udp_conns_order.append(uc)
                events.append(
                    CorrelatedEvent(
                        line_no=line_no,
                        wall_time=uc.wall_time,
                        sec_of_day=parse_wall_seconds(uc.wall_time),
                        kind="UDP_CONN",
                        text=f"#{uc.seq} {uc.addr}:{uc.port} inst={uc.inst}",
                        session_id=sid,
                    )
                )
                continue

            m_uenq = RE_UDP_ENQ.search(line)
            if m_uenq:
                seq = int(m_uenq.group(1))
                rel_flag = m_uenq.group(7)
                raw_len = int(m_uenq.group(6))
                enq = EnqueueEvent(
                    kind="UDP-ENQ",
                    seq=seq,
                    rel_s=float(m_uenq.group(2)),
                    wall_time=m_uenq.group(3),
                    tag="UDP_REL" if rel_flag == "1" else "UDP_UNREL",
                    main_cmd=f"rel={rel_flag}",
                    sub_cmd=m_uenq.group(5),   # msg=0x....
                    ui_seq=m_uenq.group(4),    # inst=0x....
                    raw_len=raw_len,
                    wire_est=raw_len,
                    ret=int(m_uenq.group(8)),
                    plain64=m_uenq.group(9),
                    ascii_preview=m_uenq.group(10),
                    line_no=line_no,
                    session_id=sid,
                )
                udp_by_key[(sid, seq)] = enq
                enqueues_order.append(enq)
                continue

            m_ucs = RE_UDP_CS.search(line)
            if m_ucs:
                enq = udp_by_key.get((sid, int(m_ucs.group(1))))
                if enq is not None:
                    enq.cs_frames.extend([p.strip() for p in m_ucs.group(2).split(" <- ") if p.strip()])
                continue

            m_uresp = RE_UDP_RESP.search(line)
            if m_uresp:
                resp = ResponseEvent(
                    kind="UDP-RESP",
                    seq=int(m_uresp.group(1)),
                    rel_s=float(m_uresp.group(2)),
                    wall_time=m_uresp.group(3),
                    target_id=m_uresp.group(4),
                    meta=f"skipShort={m_uresp.group(7)}",
                    length=int(m_uresp.group(5)),
                    ret=int(m_uresp.group(6)),
                    plain64=m_uresp.group(8),
                    ascii_preview=m_uresp.group(9),
                    line_no=line_no,
                    session_id=sid,
                )
                responses_order.append(resp)
                events.append(
                    CorrelatedEvent(
                        line_no=line_no,
                        wall_time=resp.wall_time,
                        sec_of_day=parse_wall_seconds(resp.wall_time),
                        kind="UDP_RESP",
                        text=f"#{resp.seq} inst={resp.target_id} len={resp.length} ret={resp.ret} {resp.meta} ascii=\"{resp.ascii_preview[:60]}\"",
                        session_id=sid,
                    )
                )
                continue

            m_uopt = RE_UDP_OPT.search(line)
            if m_uopt:
                wall = m_uopt.group(3)
                events.append(
                    CorrelatedEvent(
                        line_no=line_no,
                        wall_time=wall,
                        sec_of_day=parse_wall_seconds(wall),
                        kind="UDP_OPT",
                        text=f"#{m_uopt.group(1)} +{m_uopt.group(2)}s {m_uopt.group(4).strip()}",
                        session_id=sid,
                    )
                )
                continue

            m_uopt_cs = RE_UDP_OPT_CS.search(line)
            if m_uopt_cs:
                opt_tag = f"#{m_uopt_cs.group(1)} "
                for idx in range(len(events) - 1, -1, -1):
                    if events[idx].session_id == sid and events[idx].kind == "UDP_OPT" and events[idx].text.startswith(opt_tag):
                        events[idx].text += f" cs=({m_uopt_cs.group(2).strip()})"
                        break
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
                        session_id=sid,
                    )
                )
                continue

            if any(k in line for k in (
                "GiantSDK_nativeOnEvent",
                "OnErrorMsg:",
                "[NET-TRACE] [EVENT-INIT]",
                "[NET-TRACE] [IL2CPP-HOOK]",
                "[NET-TRACE] [SOCK-REBIND]",
                "[NET-TRACE] [RPC-INIT]",
                "token code:",
                "turingID.ticket",
                "GameCoreCenter:gameOver",
            )):
                m_st = RE_STDERR_LINE.match(line)
                wall = ""
                body = line
                if m_st:
                    wall = m_st.group(2) or m_st.group(1) or ""
                    body = m_st.group(3) or line
                if "OnErrorMsg:" in line:
                    kind = "ERROR_MSG"
                elif "[EVENT-INIT]" in line:
                    kind = "EVENT_INIT"
                elif "[IL2CPP-HOOK]" in line:
                    kind = "IL2CPP_HOOK"
                elif "[SOCK-REBIND]" in line:
                    kind = "SOCK_REBIND"
                elif "[RPC-INIT]" in line:
                    kind = "RPC_INIT"
                elif "token code:" in line or "turingID.ticket" in line:
                    kind = "RISK_TICKET"
                elif "gameOver" in line:
                    kind = "GAME_STATE"
                else:
                    kind = "NATIVE_EVENT"
                events.append(
                    CorrelatedEvent(
                        line_no=line_no,
                        wall_time=wall,
                        sec_of_day=parse_wall_seconds(wall) if wall else None,
                        kind=kind,
                        text=body.strip(),
                        session_id=sid,
                    )
                )

    return traces_order, enqueues_order, responses_order, udp_conns_order, events, sessions


def parse_log_ex(log_path: str) -> Tuple[List[TraceEvent], List[EnqueueEvent], List[CorrelatedEvent]]:
    traces_order, enqueues_order, _resps, _uconns, events, _sessions = parse_log_full(log_path)
    return traces_order, enqueues_order, events


def parse_log(log_path: str) -> Tuple[List[TraceEvent], List[CorrelatedEvent]]:
    traces_order, _enqueues, events = parse_log_ex(log_path)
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
    ap.add_argument("--max-method-span", default="0x20000", help="Max byte distance from IL2CPP method start (default: 0x20000)")
    ap.add_argument("--max-native-span", default="0x800", help="Max byte distance from exported native symbol (default: 0x800)")
    ap.add_argument("--only-len", action="append", help="Filter packet lengths (e.g. --only-len 852 --only-len 100 or 852,100)")
    ap.add_argument("--min-len", type=int, default=0, help="Filter packets with len >= min-len (default: 0)")
    ap.add_argument("--context-sec", type=float, default=1.0, help="Seconds window around each packet to print nearby events (default: 1.0)")
    ap.add_argument("--unique-only", action="store_true", help="Print only deduplicated unique call stacks")
    ap.add_argument("--latest-session", action="store_true", help="Analyze only the latest boot/process session when multiple sessions exist in the log")
    args = ap.parse_args()

    img_base = int(args.image_base, 16) if str(args.image_base).lower().startswith("0x") else int(args.image_base)
    max_span = int(args.max_method_span, 16) if str(args.max_method_span).lower().startswith("0x") else int(args.max_method_span)
    max_nat = int(args.max_native_span, 16) if str(args.max_native_span).lower().startswith("0x") else int(args.max_native_span)

    resolver = SymbolResolver(image_base=img_base, max_method_span=max_span, max_native_span=max_nat)
    if args.script_json:
        n = resolver.load_script_json(args.script_json)
        print(f"[INIT] Loaded {n} methods from script.json: {args.script_json}")
    if args.dump_cs:
        n = resolver.load_dump_cs(args.dump_cs)
        print(f"[INIT] Loaded {n} additional methods from dump.cs: {args.dump_cs}")
    if args.binary:
        n = resolver.load_macho_binary(args.binary)
        print(f"[INIT] Loaded {n} native/ObjC symbols ({len(resolver.sections)} sections) from Mach-O: {args.binary}")

    traces, enqueues, responses, udp_conns, corr_events, sessions = parse_log_full(args.log)
    sess_by_id: Dict[int, SessionInfo] = {s.session_id: s for s in sessions}
    latest_sid = sessions[-1].session_id if sessions else 1

    if len(sessions) > 1:
        print(f"[INIT] Detected {len(sessions)} sessions in log:")
        for s in sessions:
            pid_s = f"pid={s.pid}" if s.pid else "pid=?"
            mark_s = ", ".join(s.markers[:3]) if s.markers else "-"
            print(f"  Session #{s.session_id}: lines L{s.start_line}..L{s.end_line} wall={s.start_wall or '?'}..{s.end_wall or '?'} {pid_s} markers=[{mark_s}]")
        if args.latest_session:
            print(f"[INIT] --latest-session enabled: isolating Session #{latest_sid}")
            traces = [t for t in traces if t.session_id == latest_sid]
            enqueues = [e for e in enqueues if e.session_id == latest_sid]
            responses = [r for r in responses if r.session_id == latest_sid]
            udp_conns = [u for u in udp_conns if u.session_id == latest_sid]
            corr_events = [c for c in corr_events if c.session_id == latest_sid]

    def sess_tag(sid: int) -> str:
        if len(sessions) <= 1 or args.latest_session:
            return ""
        si = sess_by_id.get(sid)
        if si and si.pid:
            return f"[S{sid}/pid={si.pid}] "
        return f"[S{sid}] "

    only_lens = parse_len_filter(args.only_len)
    filtered = [
        t for t in traces
        if t.length >= args.min_len and (only_lens is None or t.length in only_lens)
    ]
    filtered_enq = [
        e for e in enqueues
        if max(e.wire_est, e.raw_len) >= args.min_len
        and (only_lens is None or e.wire_est in only_lens or e.raw_len in only_lens)
    ]
    filtered_resp = [
        r for r in responses
        if r.length >= args.min_len and (only_lens is None or r.length in only_lens)
    ]
    print(
        f"[INIT] Parsed {len(traces)} socket sends ({len(filtered)} matched), "
        f"{len(enqueues)} enqueues ({len(filtered_enq)} matched), "
        f"{len(responses)} responses ({len(filtered_resp)} matched), "
        f"{len(udp_conns)} udp conns, {len(corr_events)} correlated events\n"
    )

    if udp_conns:
        print("=" * 88)
        print("UDP CONNECT SUMMARY ([UDP-CONN])")
        print("=" * 88)
        for uc in udp_conns:
            st = sess_tag(uc.session_id)
            rel_s = f"+{uc.rel_s:.3f}s " if uc.rel_s is not None else ""
            print(f"  {st}[#{uc.seq}] L{uc.line_no} {uc.wall_time} {rel_s}addr={uc.addr}:{uc.port} inst={uc.inst}")
        print()

    if filtered_enq:
        enq_groups: Dict[Tuple[int, str, int, str, str, Tuple[str, ...], Tuple[str, ...]], List[EnqueueEvent]] = defaultdict(list)
        for e in filtered_enq:
            enq_groups[(e.session_id, e.kind, e.wire_est, e.main_cmd, e.sub_cmd, tuple(e.cs_frames), tuple(e.bt_frames))].append(e)

        def enq_sort_key(kv):
            (sid, kind, west, _m, _s, _cs, _bt), hits = kv
            prio = 0 if west == 852 else (1 if west == 100 else 2)
            return (-sid, prio, -len(hits), -west, kind)

        print("=" * 88)
        print("ENQUEUE CALLER SUMMARY ([RPC-ENQ] / [TCP-ENQ] / [UDP-ENQ] with C#/HybridCLR Stack & Plaintext)")
        print("=" * 88)
        for gid, ((sid, kind, west, mcmd, scmd, cs_frames, bt_frames), hits) in enumerate(sorted(enq_groups.items(), key=enq_sort_key), 1):
            sample = hits[0]
            st = sess_tag(sid)
            if kind == "UDP-ENQ":
                hdr_extra = f"msg={scmd} {mcmd} len={sample.raw_len} inst={sample.ui_seq}"
            elif kind == "TCP-ENQ":
                hdr_extra = f"flag={mcmd} inst={scmd} len={sample.raw_len}"
            else:
                hdr_extra = f"main={mcmd} sub={scmd} rawLen={sample.raw_len} wireEst={west}"
            print(f"\n[EnqChain #{gid}] {st}{kind} [{sample.tag}] {hdr_extra} hits={len(hits)}")
            times_preview = ", ".join(f"#{h.seq}@{h.wall_time}" for h in hits[:8])
            if len(hits) > 8:
                times_preview += f", ... (+{len(hits) - 8} more)"
            print(f"  Occurrences: {times_preview}")
            print(f"  Sample plain64: {sample.plain64}")
            if sample.ascii_preview:
                print(f"  Sample ascii:   \"{sample.ascii_preview}\"")
            if cs_frames:
                print("  Managed / HybridCLR Stack:")
                for idx, cfr in enumerate(cs_frames):
                    print(f"    [CS {idx:02d}] {cfr}")
            else:
                print("  Managed / HybridCLR Stack: (none captured)")
            if bt_frames:
                print("  Native Stack:")
                for idx, fr in enumerate(bt_frames):
                    raw_s, sym_s = format_frame(fr, args.image, resolver)
                    if sym_s:
                        print(f"    [BT {idx:02d}] {raw_s:30s} -> {sym_s}")
                    else:
                        print(f"    [BT {idx:02d}] {raw_s}")

    if filtered_resp:
        resp_groups: Dict[Tuple[int, str, int, str, str], List[ResponseEvent]] = defaultdict(list)
        for r in filtered_resp:
            resp_groups[(r.session_id, r.kind, r.length, r.plain64[:16], r.ascii_preview[:40])].append(r)

        print("\n" + "=" * 88)
        print("RESPONSE SUMMARY ([RPC-RESP] / [UDP-RESP])")
        print("=" * 88)
        for gid, ((sid, kind, rlen, _p16, _apfx), hits) in enumerate(
            sorted(resp_groups.items(), key=lambda kv: (-kv[0][0], kv[0][1], -len(kv[1]), -kv[0][2])),
            1,
        ):
            sample = hits[0]
            st = sess_tag(sid)
            times_preview = ", ".join(f"#{h.seq}@{h.wall_time}" for h in hits[:8])
            if len(hits) > 8:
                times_preview += f", ... (+{len(hits) - 8} more)"
            print(f"\n[RespGroup #{gid}] {st}{kind} len={rlen} ret={sample.ret} target={sample.target_id} {sample.meta} hits={len(hits)}")
            print(f"  Occurrences: {times_preview}")
            print(f"  Sample plain64: {sample.plain64}")
            if sample.ascii_preview:
                print(f"  Sample ascii:   \"{sample.ascii_preview}\"")

    udp_opts = [c for c in corr_events if c.kind == "UDP_OPT"]
    if udp_opts:
        print("\n" + "=" * 88)
        print("UDP OPT SUMMARY ([UDP-OPT] Burst Ops & 1s Telemetry)")
        print("=" * 88)
        for c in udp_opts[:40]:
            st = sess_tag(c.session_id)
            print(f"  {st}L{c.line_no} {c.wall_time} {c.text}")
        if len(udp_opts) > 40:
            print(f"  ... (+{len(udp_opts) - 40} more [UDP-OPT] lines)")

    if not filtered and not filtered_enq and not filtered_resp and not udp_conns and not udp_opts:
        print("No matching [NET-TRACE] records found in log.")
        return 0

    if filtered:
        # Group identical call chains by (session_id, len, tuple(frames))
        groups: Dict[Tuple[int, int, Tuple[str, ...]], List[TraceEvent]] = defaultdict(list)
        for t in filtered:
            groups[(t.session_id, t.length, tuple(t.frames))].append(t)

        # Sort newest session first, then priority lengths (852, 100), then descending hit count
        def group_sort_key(kv: Tuple[Tuple[int, int, Tuple[str, ...]], List[TraceEvent]]) -> Tuple[int, int, int, int]:
            (sid, plen, _), hits = kv
            prio = 0 if plen == 852 else (1 if plen == 100 else 2)
            return (-sid, prio, -len(hits), -plen)

        print("\n" + "=" * 88)
        print("SOCKET SEND SUMMARY (Grouped by session + len + call chain)")
        print("=" * 88)
        for gid, ((sid, plen, frames), hits) in enumerate(sorted(groups.items(), key=group_sort_key), 1):
            sample = hits[0]
            st = sess_tag(sid)
            tag = f"LEN{plen}" if plen in (852, 100) else sample.tag
            print(f"\n[Chain #{gid}] {st}len={plen} [{tag}] hits={len(hits)} api={sample.api} peer={sample.peer}")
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

    if not args.unique_only and filtered:
        print("\n" + "=" * 88)
        print("TIMELINE & NEARBY EVENT CORRELATION")
        print("=" * 88)
        last_sid_printed = -1
        for t in filtered:
            if t.session_id != last_sid_printed:
                last_sid_printed = t.session_id
                si = sess_by_id.get(t.session_id)
                pid_s = f" pid={si.pid}" if si and si.pid else ""
                span_s = f" L{si.start_line}..L{si.end_line}" if si else ""
                print(f"\n--- SESSION #{t.session_id}{pid_s}{span_s} ---")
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

            if t_sec is not None:
                for eq in enqueues:
                    if eq.session_id == t.session_id and eq.wire_est == t.length:
                        esec = parse_wall_seconds(eq.wall_time)
                        if esec is not None:
                            edt = esec - t_sec
                            if edt > 43200.0:
                                edt -= 86400.0
                            elif edt < -43200.0:
                                edt += 86400.0
                            if -1.0 <= edt <= 0.15:
                                cs_top = eq.cs_frames[0] if eq.cs_frames else "-"
                                print(f"  {edt:+6.3f}s [{eq.kind} match] #{eq.seq} main={eq.main_cmd} sub={eq.sub_cmd} rawLen={eq.raw_len} topCS={cs_top} ascii=\"{eq.ascii_preview[:80]}\"")
                if corr_events:
                    nearby = []
                    for cev in corr_events:
                        if cev.session_id != t.session_id:
                            continue
                        if cev.sec_of_day is not None:
                            dt = cev.sec_of_day - t_sec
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
    sids_with_sock = {t.session_id for t in filtered}
    enq_only_sids = {e.session_id for e in filtered_enq} | {r.session_id for r in filtered_resp} | {u.session_id for u in udp_conns}
    rem_sids = enq_only_sids - sids_with_sock
    if not args.unique_only and rem_sids:
        print("\n" + "=" * 88)
        print("ENQUEUE & RESPONSE TIMELINE (Sessions without socket sends)")
        print("=" * 88)
        timeline_items: List[Tuple[int, int, str]] = []
        for uc in udp_conns:
            if uc.session_id in rem_sids:
                timeline_items.append((uc.session_id, uc.line_no, f"{uc.wall_time} [UDP-CONN] #{uc.seq} addr={uc.addr}:{uc.port} inst={uc.inst}"))
        for e in filtered_enq:
            if e.session_id not in rem_sids:
                continue
            cs_top = e.cs_frames[0] if e.cs_frames else "-"
            if e.kind == "UDP-ENQ":
                desc = f"{e.wall_time} [UDP-ENQ] #{e.seq} {e.main_cmd} msg={e.sub_cmd} len={e.raw_len} ret={e.ret} topCS={cs_top} ascii=\"{e.ascii_preview[:60]}\""
            elif e.kind == "TCP-ENQ":
                desc = f"{e.wall_time} [TCP-ENQ] #{e.seq} len={e.raw_len} flag={e.main_cmd} ret={e.ret} topCS={cs_top} ascii=\"{e.ascii_preview[:60]}\""
            else:
                desc = f"{e.wall_time} [RPC-ENQ] #{e.seq} [{e.tag}] main={e.main_cmd} sub={e.sub_cmd} seq={e.ui_seq} rawLen={e.raw_len} wireEst={e.wire_est} topCS={cs_top} ascii=\"{e.ascii_preview[:60]}\""
            timeline_items.append((e.session_id, e.line_no, desc))
        for r in filtered_resp:
            if r.session_id in rem_sids:
                timeline_items.append((r.session_id, r.line_no, f"{r.wall_time} [{r.kind}] #{r.seq} len={r.length} ret={r.ret} {r.meta} target={r.target_id} ascii=\"{r.ascii_preview[:60]}\""))
        for cev in corr_events:
            if cev.session_id in rem_sids and cev.kind in ("ERROR_MSG", "RPC_INIT", "IL2CPP_HOOK", "SOCK_REBIND", "RISK_TICKET", "RPC_TEL", "UDP_OPT"):
                timeline_items.append((cev.session_id, cev.line_no, f"{cev.wall_time or '?'} [{cev.kind}] {cev.text}"))

        last_sid_printed = -1
        for sid, lno, desc in sorted(timeline_items, key=lambda x: (x[0], x[1])):
            if sid != last_sid_printed:
                last_sid_printed = sid
                si = sess_by_id.get(sid)
                pid_s = f" pid={si.pid}" if si and si.pid else ""
                span_s = f" L{si.start_line}..L{si.end_line}" if si else ""
                print(f"\n--- SESSION #{sid}{pid_s}{span_s} ---")
            print(f"  L{lno}: {desc}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
