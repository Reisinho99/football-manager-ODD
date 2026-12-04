"""FM24 VTable Inspector: read-only metadata for two in-match native classes.

Does not disassemble the executable, hook game methods, scan all memory or
claim that either class owns the live scoreboard. All output addresses are
module-relative RVAs; no machine-code bytes or executable are exported.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys
import time
from datetime import datetime
from pathlib import Path

from tools.preview_cup_odds import decode_vector_header, open_supported_reader

MAX_SLOTS = 48
VIEWER_VECTOR_LIMIT = 24
KNOWN_VIEWER_VTABLE_RVA = 0x5604E38


def pe_executable_ranges(path):
    """Read PE section headers to distinguish executable vtable targets."""
    blob = Path(path).read_bytes()
    if len(blob) < 0x100 or blob[:2] != b"MZ":
        raise RuntimeError("The FM24 binary does not have a valid MZ header.")
    pe = struct.unpack_from("<I", blob, 0x3C)[0]
    if pe + 24 > len(blob) or blob[pe:pe+4] != b"PE\0\0":
        raise RuntimeError("The FM24 binary does not have a valid PE header.")
    count, opt_size = struct.unpack_from("<H", blob, pe+6)[0], struct.unpack_from("<H", blob, pe+20)[0]
    if count > 96:
        raise RuntimeError("Unreasonable PE section count.")
    image_size = struct.unpack_from("<I", blob, pe+24+56)[0]
    start = pe+24+opt_size
    if start+count*40 > len(blob) or image_size <= 0:
        raise RuntimeError("Invalid PE section table.")
    ranges=[]
    for i in range(count):
        raw=blob[start+i*40:start+(i+1)*40]
        virtual_size, rva, disk_size, flags=struct.unpack_from("<IIII",raw,8)[0],struct.unpack_from("<I",raw,12)[0],struct.unpack_from("<I",raw,16)[0],struct.unpack_from("<I",raw,36)[0]
        if flags & 0x20000000:
            ranges.append((rva, rva+max(virtual_size,disk_size)))
    if not ranges:
        raise RuntimeError("No executable PE section found.")
    return image_size,ranges


def classify_pointer(value, base, size, executable_ranges):
    if not isinstance(value,int) or value<base or value>=base+size:
        return {"kind":"outside_module","rva":None}
    rva=value-base
    is_code=any(lo<=rva<hi for lo,hi in executable_ranges)
    return {"kind":"executable" if is_code else "non_executable","rva":hex(rva)}


def table_metadata(reader, base, image_size, executable_ranges, name, table_rva):
    data=reader.bytes(base+table_rva,MAX_SLOTS*8)
    if not data or len(data)!=MAX_SLOTS*8:
        return {"name":name,"vtable_rva":hex(table_rva),"status":"unreadable"}
    items=[]
    for i,(pointer,) in enumerate(struct.iter_unpack("<Q",data)):
        p=classify_pointer(pointer,base,image_size,executable_ranges)
        items.append({"slot":i,"offset":hex(i*8),**p})
    # The array boundary is not known: a contiguous run of executable targets
    # is only a likely function prefix, not a proved C++ class boundary.
    prefix=0
    for p in items:
        if p["kind"]!="executable":
            break
        prefix+=1
    return {
        "name":name,"vtable_rva":hex(table_rva),"status":"ok",
        "executable_prefix_count":prefix,
        "boundary_status":"unknown_not_proven",
        "slots":items,
    }


def compare_tables(a,b):
    if a.get("status")!="ok" or b.get("status")!="ok":
        return {"status":"unavailable"}
    # Only each table's initial contiguous executable entries are within
    # its observed prefix. A fixed-size read crosses adjacent vtables!
    left={p["rva"] for p in a["slots"][:a["executable_prefix_count"]]
          if p["kind"]=="executable"}
    right={p["rva"] for p in b["slots"][:b["executable_prefix_count"]]
           if p["kind"]=="executable"}
    return {
        "shared_executable_rvas":sorted(left&right,key=lambda x:int(x,16)),
        "shared_count":len(left&right),
        "relative_vtable_distance_bytes":int(b["vtable_rva"],16)-int(a["vtable_rva"],16),
        "note":"Compare only contiguous executable prefixes; fixed-size reads can overlap physically adjacent vtables. Prefix boundaries remain unproven.",
    }


def verify_live_viewer(reader,layout,module):
    base=module.base_address
    manager=reader.ptr(base+layout.match_session_pointer_rva)
    if not manager or reader.ptr(manager)!=base+layout.match_session_vtable_rva:
        return {"status":"no_valid_manager"}
    raw=reader.bytes(manager+8,24)
    header=decode_vector_header(raw,8,8,8,allow_null_empty=True) if raw else None
    if not header:
        return {"status":"invalid_session_vector"}
    count=header[3]
    if count==0:
        return {"status":"no_active_session","session_count":0}
    slots=reader.bytes(header[0],count*8)
    if not slots or len(slots)!=count*8:
        return {"status":"session_vector_unreadable"}
    observed=[]
    for (session,) in struct.iter_unpack("<Q",slots):
        if not session or reader.ptr(session)!=base+layout.game_match_session_vtable_rva:
            continue
        vector=reader.bytes(session+0x28,24)
        v=decode_vector_header(vector,8,VIEWER_VECTOR_LIMIT,VIEWER_VECTOR_LIMIT,allow_null_empty=True) if vector else None
        if not v:
            observed.append({"status":"invalid_viewer_vector"})
            continue
        sample=reader.bytes(v[0],v[3]*8) if v[3] else b""
        if sample is None or len(sample)!=v[3]*8:
            observed.append({"status":"unreadable_viewer_vector"})
            continue
        viewer_rvas=[]
        for (addr,) in struct.iter_unpack("<Q",sample):
            vt=reader.ptr(addr) if addr else None
            viewer_rvas.append(
                hex(vt-base) if vt and base<=vt<base+0x8000000 else None
            )
        observed.append({
            "status":"ok","viewer_count":v[3],
            "viewer_vtable_rvas":viewer_rvas,
            "target_observed":hex(KNOWN_VIEWER_VTABLE_RVA) in viewer_rvas,
        })
    return {
        "status":"validated_sessions" if observed else "no_valid_game_sessions",
        "session_count":len(observed),
        "sessions":observed,
    }


def snapshot(reader,layout,module,image_size,exe_ranges):
    base=module.base_address
    targets=[
        ("viewer_observed_previous",KNOWN_VIEWER_VTABLE_RVA),
        ("game_match_session",layout.game_match_session_vtable_rva),
    ]
    tables=[table_metadata(reader,base,image_size,exe_ranges,name,rva)
            for name,rva in targets]
    return {
        "live_viewer_validation":verify_live_viewer(reader,layout,module),
        "vtables":tables,
        "comparison":compare_tables(*tables),
    }


def self_test():
    base=0x10000000
    class Fake:
        def __init__(self):self.mem={}
        def bytes(self,a,n):
            for start,raw in self.mem.items():
                off=a-start
                if 0<=off and off+n<=len(raw):return raw[off:off+n]
            return None
    f=Fake()
    f.mem[base+0x200]=struct.pack("<"+("Q"*MAX_SLOTS),*(
        [base+0x3000,base+0x3100,base+0x4000]+[0]*(MAX_SLOTS-3)))
    f.mem[base+0x500]=struct.pack("<"+("Q"*MAX_SLOTS),*(
        [base+0x3000,base+0x3300,base+0x4000]+[0]*(MAX_SLOTS-3)))
    first=table_metadata(f,base,0x10000,[(0x3000,0x4000)],"one",0x200)
    other=table_metadata(f,base,0x10000,[(0x3000,0x4000)],"two",0x500)
    assert first["executable_prefix_count"]==2
    assert first["slots"][2]["kind"]=="non_executable"
    assert compare_tables(first,other)["shared_executable_rvas"]==["0x3000"]
    # Regression: 0xD0-separated vtables overlap in the last 22 entries
    # of a 48-slot read, but this MUST NOT count as shared class methods.
    shifted=Fake()
    vstart=0x5604e38
    session=vstart+0xd0
    base2=0x10000000
    raw=bytearray(0x350)
    for i,func in enumerate((0x244ab0,0x244730,0x2448a0,0x244840,0x2447b0)):
        struct.pack_into("<Q",raw,i*8,base2+func)
    for i in range(30):
        struct.pack_into("<Q",raw,0xd0+i*8,base2+0x248000+i*16)
    shifted.mem[base2+vstart]=bytes(raw)
    va=table_metadata(shifted,base2,0x8000000,[(0x200000,0x300000)],"v",vstart)
    vb=table_metadata(shifted,base2,0x8000000,[(0x200000,0x300000)],"s",session)
    assert va["executable_prefix_count"]==5
    assert vb["executable_prefix_count"]==30
    assert compare_tables(va,vb)["shared_count"]==0
    assert classify_pointer(base-1,base,0x10000,[(0x3000,0x4000)])["rva"] is None
    print("VTable Inspector self-test OK: executables, invalid slots, cross-table shared pointers.")


def main():
    parser=argparse.ArgumentParser(description="FMODD VTable Inspector (read-only)")
    parser.add_argument("--out",type=Path)
    parser.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if sys.platform!="win32":
        parser.error("Requires Windows.")
    print("FMODD VTABLE INSPECTOR | so leitura | sem codigo executavel exportado")
    print("Abre o relvado da partida e PAUSA. Nao precisas de esperar por golos.")
    input("ENTER para identificar as vtables nativas: ")
    with open_supported_reader() as (game_path,layout,module,reader):
        if layout.key!="fm24":
            raise RuntimeError("Este diagnostico e exclusivo do FM24.")
        if layout.game_match_session_vtable_rva is None:
            raise RuntimeError("Este build nao tem vtable de GAME_MATCH_SESSION verificada.")
        image_size,ranges=pe_executable_ranges(game_path)
        before=snapshot(reader,layout,module,image_size,ranges)
        time.sleep(0.20)
        after=snapshot(reader,layout,module,image_size,ranges)
    doc={
        "schema_version":1,
        "type":"fmodd_native_vtable_metadata",
        "created_at":datetime.now().isoformat(timespec="seconds"),
        "game":"fm24","read_only":True,
        "requested_targets":["0x5604e38","0x5604f08"],
        "executable_sections_count":len(ranges),
        "image_size_bytes":image_size,
        "vtables":before["vtables"],
        "comparison":before["comparison"],
        "live_viewer_validation":before["live_viewer_validation"],
        "snapshot_stable":before==after,
        "limitations":"No code bytes, absolute pointers, symbols, call graph, class names or proof of scorer ownership. A vtable prefix is not a class boundary.",
    }
    out=args.out or (
        Path(os.environ.get("USERPROFILE") or Path.home()) /
        "Documents" / "FMODD-Live-Diagnostics" /
        f"fmodd_vtable_inspector_{datetime.now():%Y%m%d_%H%M%S}.json"
    )
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(doc,ensure_ascii=False,indent=2),encoding="utf-8")
    print("Relatorio:",out)
    for t in doc["vtables"]:
        print(t["name"],t["status"],"funcoes consecutivas provaveis:",t.get("executable_prefix_count",0))
    print("Envia-me o JSON para compararmos as funcoes entre os objetos.")
    return 0


if __name__=="__main__":
    try:raise SystemExit(main())
    except KeyboardInterrupt:raise SystemExit(130)
    except Exception as exc:
        import traceback
        print("Erro:",exc,flush=True)
        traceback.print_exc()
        try:input("Pressiona ENTER para fechar: ")
        except (KeyboardInterrupt,EOFError):pass
        raise SystemExit(1)
