"""FM24 standalone read-only active match session mapper."""
from __future__ import annotations
import argparse
import json
import os
import struct
import sys
from datetime import datetime
from pathlib import Path

from fm_collector.win32 import open_process
from tools.initial_data_audit import Reader, select_process_layout

MAX_SESSIONS = 32
MAX_VIEWERS = 64
SAMPLE_BYTES = 256

def vector(reader, address, offset, limit):
    raw = reader.bytes(address + offset, 24)
    if raw is None or len(raw) != 24:
        return {"valid": False, "reason": "header_unreadable"}
    start, end, cap = struct.unpack("<QQQ", raw)
    if start == end == cap == 0:
        return {"valid": True, "count": 0, "entries": []}
    if not (0 < start <= end <= cap and (end-start) % 8 == 0 and
            (cap-start) % 8 == 0 and (end-start)//8 <= limit):
        return {"valid": False, "reason": "header_invalid"}
    count = (end-start)//8
    data = reader.bytes(start, count*8) if count else b""
    if data is None or len(data) != count*8:
        return {"valid": False, "reason": "entries_unreadable"}
    return {"valid": True, "count": count,
            "entries": [hex(v) for (v,) in struct.iter_unpack("<Q", data)]}

def sample(reader, address):
    data = reader.bytes(address, SAMPLE_BYTES)
    if data is None or len(data) != SAMPLE_BYTES:
        return {"readable": False}
    return {"readable": True, "bytes": len(data), "hex": data.hex()}

def capture():
    pid, _exe, layout = select_process_layout()
    if layout.key != "fm24":
        raise RuntimeError("Este diagnostico funciona apenas com FM24.")
    with open_process(pid) as process:
        module = layout.module(process)
        if not module:
            raise RuntimeError("Modulo de FM24 indisponivel.")
        reader = Reader(process, module.base_address, layout)
        base = module.base_address
        p_rva = layout.match_session_pointer_rva
        m_vt = layout.match_session_vtable_rva
        s_vt = layout.game_match_session_vtable_rva
        if None in (p_rva, m_vt, s_vt):
            raise RuntimeError("Layout de sessoes FM24 indisponivel.")
        manager = reader.ptr(base + p_rva)
        valid_manager = bool(manager and reader.ptr(manager) == base + m_vt)
        report = {"schema_version": 1, "kind": "fmodd_fm24_session_mapper",
                  "created_at": datetime.now().isoformat(timespec="seconds"),
                  "read_only": True, "pid": pid, "layout": layout.key,
                  "manager": hex(manager) if manager else None,
                  "manager_validated": valid_manager, "sessions": []}
        if not valid_manager:
            report["reason"] = "manager_not_validated"
            return report
        sessions = vector(reader, manager, 0x08, MAX_SESSIONS)
        report["session_vector"] = {k:v for k,v in sessions.items() if k != "entries"}
        if not sessions["valid"]:
            return report
        for ptr in sessions["entries"]:
            address = int(ptr, 16)
            valid = bool(address and reader.ptr(address) == base + s_vt)
            node = {"address": ptr, "vtable_validated": valid}
            if valid:
                node["session_sample"] = sample(reader, address)
                viewers = vector(reader, address, 0x28, MAX_VIEWERS)
                node["viewer_vector"] = {k:v for k,v in viewers.items() if k != "entries"}
                if viewers["valid"]:
                    node["viewer_objects"] = []
                    for item in viewers["entries"]:
                        vaddr = int(item,16)
                        first = reader.ptr(vaddr) if vaddr else None
                        node["viewer_objects"].append({
                            "address": item, "first_qword": hex(first) if first else None,
                            "sample": sample(reader, vaddr) if vaddr else {"readable": False}})
            report["sessions"].append(node)
        return report

def main():
    parser = argparse.ArgumentParser(description="FMODD FM24 Session Mapper (read-only)")
    args = parser.parse_args()
    report = capture()
    output_dir = Path.home() / "Documents" / "FMODD-Live-Diagnostics"
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / ("session_mapper_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".json")
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("Relatorio guardado:", output)
    print("Sessoes validadas:", sum(s.get("vtable_validated", False) for s in report["sessions"]))

if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("Diagnostico nao concluido:", error, file=sys.stderr)
        sys.exit(1)
