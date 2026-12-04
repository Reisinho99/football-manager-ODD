"""FM24 GAME_MATCH relationship diagnostic; read-only, two snapshots, no goals required.

Records exact offsets of GAME_MATCH pointers from verified session/viewer and
attended-match structures. Fresh Reader for each snapshot avoids cached pages.
No absolute addresses or arbitrary pointer values are exported.
"""
from __future__ import annotations
import argparse
import json
import os
import struct
import sys
from datetime import datetime
from pathlib import Path

from tools.preview_cup_odds import decode_vector_header,open_supported_reader
from tools.initial_data_audit import Reader

MATCH_VTABLE_RVA=0x56083C8
HUMAN_HOLDER_RVA=0x6374488
MAX_SESSIONS=8
MAX_VIEWERS=24
MAX_ATTENDED=16
MAX_OFFSETS=512  # 4096 bytes of pointer slots per rooted object
MATCH_HOME=52728
MATCH_AWAY=52736
TEAM_GOALS=0x248
MATCH_TICKS=2536
MATCH_FLAGS=2724


def unpack_ptrs(raw):
    return [(i*8,v) for i,(v,) in enumerate(struct.iter_unpack("<Q",raw))]


def pointer_list(reader,where,maximum):
    raw=reader.bytes(where,24)
    header=decode_vector_header(raw,8,maximum,maximum,allow_null_empty=True) if raw and len(raw)==24 else None
    if header is None:
        return None
    if not header[3]:return []
    data=reader.bytes(header[0],header[3]*8)
    if not data or len(data)!=header[3]*8:return None
    return [v for _,v in unpack_ptrs(data) if v]


def safe_match(reader,addr,base):
    if not addr or reader.ptr(addr)!=base+MATCH_VTABLE_RVA:
        return None
    home=reader.ptr(addr+MATCH_HOME)
    away=reader.ptr(addr+MATCH_AWAY)
    if not home or not away or home==away:
        return None
    h=reader.u8(home+TEAM_GOALS)
    a=reader.u8(away+TEAM_GOALS)
    ticks=reader.u32(addr+MATCH_TICKS)
    flags=reader.u32(addr+MATCH_FLAGS)
    if None in (h,a,ticks,flags) or h>30 or a>30 or ticks>180*240:
        return None
    return {"counters":[h,a],"clock_ticks":ticks,"finished":bool(flags&4)}


def collect_roots(reader,layout,module):
    base=module.base_address
    roots=[]
    manager=reader.ptr(base+layout.match_session_pointer_rva)
    if manager and reader.ptr(manager)==base+layout.match_session_vtable_rva:
        sessions=pointer_list(reader,manager+8,MAX_SESSIONS)
        if sessions is not None:
            for i,session in enumerate(sessions):
                if reader.ptr(session)!=base+layout.game_match_session_vtable_rva:continue
                roots.append(("session_%d"%i,session))
                viewers=pointer_list(reader,session+0x28,MAX_VIEWERS)
                if viewers is not None:
                    for j,viewer in enumerate(viewers):
                        if reader.ptr(viewer):
                            roots.append(("session_%d_viewer_%d"%(i,j),viewer))
    holder=reader.ptr(base+HUMAN_HOLDER_RVA)
    if holder:
        attended=pointer_list(reader,holder+0x130,MAX_ATTENDED)
        if attended is not None:
            for i,item in enumerate(attended):
                fixture=reader.ptr(item)
                if fixture and reader.ptr(fixture)==base+layout.fixture_vtable_rva:
                    roots.append(("attended_%d"%i,item))
                    roots.append(("attended_%d_fixture"%i,fixture))
    return roots


def read_snapshot(reader,layout,module):
    base=module.base_address
    roots=collect_roots(reader,layout,module)
    links=[]
    observations={}
    for role,addr in roots:
        data=reader.bytes(addr,MAX_OFFSETS*8)
        if not data or len(data)!=MAX_OFFSETS*8:
            continue
        if role.startswith("session_") and "_viewer_" not in role:
            minute=reader.u32(addr+0xE8)
            ticks=reader.u32(addr+0xB8)
            observations[role]={"minute_at_0xe8":minute,"ticks_at_0xb8":ticks}
        for offset,pointer in unpack_ptrs(data):
            if not pointer or pointer%8:
                continue
            if reader.ptr(pointer)!=base+MATCH_VTABLE_RVA:
                continue
            match=safe_match(reader,pointer,base)
            if match is None:continue
            links.append({"root":role,"pointer_offset":hex(offset),
                          "match":match})
    links.sort(key=lambda x:(x["root"],int(x["pointer_offset"],16)))
    return {"root_names":[name for name,_ in roots],
            "session_clocks":observations,
            "game_match_links":links,
            "game_match_link_count":len(links)}


def compare(first,second):
    a={(x["root"],x["pointer_offset"]):x["match"] for x in first["game_match_links"]}
    b={(x["root"],x["pointer_offset"]):x["match"] for x in second["game_match_links"]}
    out=[]
    for key in sorted(set(a)|set(b)):
        before=a.get(key)
        after=b.get(key)
        out.append({"root":key[0],"pointer_offset":key[1],
                    "present_in_both":before is not None and after is not None,
                    "counter_changed":bool(before and after and before["counters"]!=after["counters"]),
                    "clock_advanced":bool(before and after and after["clock_ticks"]>before["clock_ticks"])})
    return {"links":out,
            "any_match_clock_advanced":any(x["clock_advanced"] for x in out),
            "any_counters_changed":any(x["counter_changed"] for x in out)}


def self_test():
    class Fake:
        def __init__(self):self.mem={}
        def bytes(self,a,n):
            for start,data in self.mem.items():
                off=a-start
                if 0<=off and off+n<=len(data):return data[off:off+n]
            return None
        def ptr(self,a):
            raw=self.bytes(a,8)
            return struct.unpack("<Q",raw)[0] if raw else None
        def u8(self,a):
            raw=self.bytes(a,1)
            return raw[0] if raw else None
        def u32(self,a):
            raw=self.bytes(a,4)
            return struct.unpack("<I",raw)[0] if raw else None
    class Obj:pass
    base=0x10000000
    f=Fake()
    layout=Obj();module=Obj();module.base_address=base
    layout.match_session_pointer_rva=0x1000
    layout.match_session_vtable_rva=0x2000
    layout.game_match_session_vtable_rva=0x3000
    layout.fixture_vtable_rva=0x4000
    f.mem[base+0x1000]=struct.pack("<Q",0x200000)
    f.mem[0x200000]=struct.pack("<Q",base+0x2000)+struct.pack("<QQQ",0x210000,0x210008,0x210008)
    f.mem[0x210000]=struct.pack("<Q",0x300000)
    session=bytearray(MAX_OFFSETS*8)
    struct.pack_into("<Q",session,0,base+0x3000)
    struct.pack_into("<Q",session,0x100,0x500000)
    struct.pack_into("<I",session,0xE8,12)
    struct.pack_into("<I",session,0xB8,2880)
    struct.pack_into("<QQQ",session,0x28,0,0,0)
    f.mem[0x300000]=bytes(session)
    m=bytearray(MATCH_AWAY+8)
    struct.pack_into("<Q",m,0,base+MATCH_VTABLE_RVA)
    struct.pack_into("<Q",m,MATCH_HOME,0x600000)
    struct.pack_into("<Q",m,MATCH_AWAY,0x700000)
    struct.pack_into("<I",m,MATCH_TICKS,2880)
    f.mem[0x500000]=bytes(m)
    team=bytearray(0x250);f.mem[0x600000]=bytes(team);f.mem[0x700000]=bytes(team)
    first=read_snapshot(f,layout,module)
    assert first["game_match_links"][0]["pointer_offset"]=="0x100"
    assert first["session_clocks"]["session_0"]["minute_at_0xe8"]==12
    mm=bytearray(m);struct.pack_into("<I",mm,MATCH_TICKS,3360)
    f.mem[0x500000]=bytes(mm)
    other=bytearray(team);other[TEAM_GOALS]=1;f.mem[0x600000]=bytes(other)
    second=read_snapshot(f,layout,module)
    comp=compare(first,second)
    assert comp["any_match_clock_advanced"] and comp["any_counters_changed"]
    assert compare(first,first)["any_counters_changed"] is False
    print("Relationship Inspector self-test OK: field provenance and two-snapshot delta.")


def main():
    parser=argparse.ArgumentParser(description="FMODD GAME_MATCH Relationship Inspector (read only)")
    parser.add_argument("--self-test",action="store_true")
    parser.add_argument("--out",type=Path)
    args=parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if sys.platform!="win32":parser.error("Requer Windows.")
    print("FMODD GAME_MATCH RELATIONSHIP INSPECTOR | so leitura")
    print("Abre o relvado e PAUSA a partida.")
    input("ENTER para a primeira leitura: ")
    with open_supported_reader() as (_path,layout,module,reader):
        if layout.key!="fm24":raise RuntimeError("Este diagnostico e para FM24.")
        first=read_snapshot(Reader(reader.process,module.base_address,layout),layout,module)
        print("Primeira leitura concluida. Ligacoes:",first["game_match_link_count"])
        print("Volta ao FM24, deixa o relogio avancar cerca de 1-3 minutos e PAUSA.")
        input("ENTER para a segunda leitura: ")
        second=read_snapshot(Reader(reader.process,module.base_address,layout),layout,module)
    result={"schema_version":1,"type":"fmodd_game_match_relationship_inspector",
            "created_at":datetime.now().isoformat(timespec="seconds"),
            "read_only":True,"first":first,"second":second,
            "comparison":compare(first,second),
            "limitations":"No absolute addresses or memory dumps. Offset provenance identifies a slot, not necessarily a stable object across snapshots. Matching numbers do not prove fixture identity or live scoreboard."}
    out=args.out or(Path(os.environ.get("USERPROFILE") or Path.home())/
        "Documents"/"FMODD-Live-Diagnostics"/
        ("fmodd_game_match_relationships_%s.json"%datetime.now().strftime("%Y%m%d_%H%M%S")))
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
    print("Guardado em:",out)
    print("Envie o JSON para avaliarmos as ligacoes e os relogios.")
    return 0


if __name__=="__main__":
    try:raise SystemExit(main())
    except KeyboardInterrupt:raise SystemExit(130)
    except Exception as exc:
        import traceback
        print("Erro:",exc,flush=True)
        traceback.print_exc()
        try:input("ENTER para fechar: ")
        except (KeyboardInterrupt,EOFError):pass
        raise SystemExit(1)
