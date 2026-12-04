"""Read-only FM24 GAME_MATCH locator based on Philip Armstead's GPLv3 Harness layout.

A report of plausible counters is NOT proof of a live scoreboard.
We deliberately avoid publishing live scores until identity and transitions are verified.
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

GAME_MATCH_VTABLE_RVA = 0x56083C8
MATCH_TEAM_HOME = 52728             # 0xCDF8
MATCH_TEAM_AWAY = 52736             # 0xCE00
MATCH_TEAM_GOALS = 0x248
MATCH_CLOCK = 2536                  # 0x09E8
MATCH_FLAGS = 2724                  # 0x0AA4
HUMAN_MATCHES_HOLDER_RVA = 0x6374488
HUMAN_MATCHES_VECTOR_OFFSET = 0x130

# Bounded scanning: this is a targeted fallback, not an unrestricted memory dump.
MAX_SCAN_BYTES = 384 * 1024 * 1024
MAX_REGION_BYTES = 128 * 1024 * 1024
SCAN_CHUNK_BYTES = 512 * 1024
MAX_CANDIDATES = 16
MAX_NEAR_POINTERS = 768
MAX_SESSION_OBJECTS = 8
MAX_VIEWERS_PER_SESSION = 24


def plausible_ptr(value):
    return isinstance(value,int) and 0x10000 <= value <= 0x7FFFFFFFFFFF


def safe_ptr(reader,address):
    return reader.ptr(address) if plausible_ptr(address) else None


def safe_u8(reader,address):
    raw=reader.bytes(address,1) if plausible_ptr(address) else None
    return raw[0] if raw and len(raw)==1 else None


def safe_u32(reader,address):
    raw=reader.bytes(address,4) if plausible_ptr(address) else None
    return struct.unpack("<I",raw)[0] if raw and len(raw)==4 else None


def get_vector(reader,address,max_count):
    raw=reader.bytes(address,24) if plausible_ptr(address) else None
    h=decode_vector_header(raw,8,max_count,max_count,allow_null_empty=True) if raw and len(raw)==24 else None
    if not h:
        return None
    count=h[3]
    if not count:
        return []
    entries=reader.bytes(h[0],count*8)
    if not entries or len(entries)!=count*8:
        return None
    return [p[0] for p in struct.iter_unpack("<Q",entries) if plausible_ptr(p[0])]


def anchors(reader,layout,module):
    base=module.base_address
    info={"validated_sessions":0,"viewer_objects":0,"attended_fixture_copies":0}
    roots=[]
    manager=safe_ptr(reader,base+layout.match_session_pointer_rva)
    if manager and safe_ptr(reader,manager)==base+layout.match_session_vtable_rva:
        sessions=get_vector(reader,manager+8,MAX_SESSION_OBJECTS)
        if sessions is not None:
            for session in sessions:
                if safe_ptr(reader,session)!=base+layout.game_match_session_vtable_rva:
                    continue
                roots.append(("game_match_session",session))
                info["validated_sessions"]+=1
                viewers=get_vector(reader,session+0x28,MAX_VIEWERS_PER_SESSION)
                if viewers is not None:
                    for viewer in viewers:
                        roots.append(("viewer_object",viewer))
                        info["viewer_objects"]+=1
    # The Harness documents this as a list of attended match objects,
    # whose first member is a FIXTURE copy, not a proven GAME_MATCH object.
    holder=safe_ptr(reader,base+HUMAN_MATCHES_HOLDER_RVA)
    if holder:
        matches=get_vector(reader,holder+HUMAN_MATCHES_VECTOR_OFFSET,16)
        if matches is not None:
            for match in matches:
                fixture_copy=safe_ptr(reader,match)
                if fixture_copy and safe_ptr(reader,fixture_copy)==base+layout.fixture_vtable_rva:
                    info["attended_fixture_copies"]+=1
                    # Do not assume match is GAME_MATCH or use its address as such.
                    roots.append(("attended_match_holder_entry",match))
    return roots,info


def read_match(reader,address,base):
    if not plausible_ptr(address) or safe_ptr(reader,address)!=base+GAME_MATCH_VTABLE_RVA:
        return None
    home=safe_ptr(reader,address+MATCH_TEAM_HOME)
    away=safe_ptr(reader,address+MATCH_TEAM_AWAY)
    if not home or not away or home==away:
        return None
    # The two team pointers and their single-byte scores are the Harness layout.
    hg=safe_u8(reader,home+MATCH_TEAM_GOALS)
    ag=safe_u8(reader,away+MATCH_TEAM_GOALS)
    clock=safe_u32(reader,address+MATCH_CLOCK)
    flags=safe_u32(reader,address+MATCH_FLAGS)
    if None in (hg,ag,clock,flags) or hg>30 or ag>30 or clock>180*60*4:
        return None
    return {
        "candidate_counters":[hg,ag],
        "clock_ticks":clock,
        "minute_from_ticks":round(clock/240,2),
        "finished_flag":bool(flags&4),
        "team_pointers_distinct":True,
        "layout_match":True,
        "fixture_identity_verified":False,
        "live_score_confirmed":False,
    }


def connected_candidates(reader,roots,base):
    """Inspect only bounded pointer fields adjacent to verified native roots."""
    seen=set()
    out=[]
    for root_type,root in roots:
        if not plausible_ptr(root):
            continue
        if root not in seen:
            seen.add(root)
            if safe_ptr(reader,root)==base+GAME_MATCH_VTABLE_RVA:
                out.append((root,root_type))
        # Limited pointer references, not recursive arbitrary graph traversal.
        data=reader.bytes(root,MAX_NEAR_POINTERS*8)
        if not data or len(data)!=MAX_NEAR_POINTERS*8:
            continue
        for (addr,) in struct.iter_unpack("<Q",data):
            if not plausible_ptr(addr) or addr in seen:
                continue
            seen.add(addr)
            if safe_ptr(reader,addr)==base+GAME_MATCH_VTABLE_RVA:
                out.append((addr,root_type+"_direct_pointer"))
            if len(out)>=MAX_CANDIDATES:
                return out
    return out


def scan_regions(reader,base,regions,read_bytes):
    """Search only committed private readable regions under a byte budget.

    The caller supplies virtual memory regions and raw ReadProcessMemory for
    production; fakes are used for testing. Skip a region above cap rather than
    silently scanning only part of it without reporting the omission.
    """
    needle=struct.pack("<Q",base+GAME_MATCH_VTABLE_RVA)
    spent=0
    scanned_regions=0
    skipped_large=0
    hits=[]
    seen=set()
    for region in regions:
        if len(hits)>=MAX_CANDIDATES or spent>=MAX_SCAN_BYTES:
            break
        if region.type!=0x20000:
            continue
        if region.size>MAX_REGION_BYTES:
            skipped_large+=1
            continue
        # A first-qword vtable search needs aligned offsets.
        area=min(region.size,MAX_SCAN_BYTES-spent)
        if area<8:
            continue
        scanned_regions+=1
        cursor=0
        while cursor<area and len(hits)<MAX_CANDIDATES:
            amount=min(SCAN_CHUNK_BYTES,area-cursor)
            if amount<8:
                break
            block=read_bytes(reader.process,region.base_address+cursor,amount)
            spent+=amount
            if block is not None and len(block)==amount:
                pos=block.find(needle)
                while pos!=-1:
                    candidate=region.base_address+cursor+pos
                    # Only aligned possible object headers, not incidental byte occurrences.
                    if candidate%8==0 and candidate not in seen:
                        seen.add(candidate)
                        hits.append(candidate)
                        if len(hits)>=MAX_CANDIDATES:
                            break
                    pos=block.find(needle,pos+1)
            cursor+=amount
    return hits,{"bytes_examined":spent,"private_regions_scanned":scanned_regions,
                 "large_regions_skipped":skipped_large,
                 "limited_by_budget":spent>=MAX_SCAN_BYTES,
                 "limited_by_candidates":len(hits)>=MAX_CANDIDATES}


def inspect(reader,layout,module,regions=None,read_bytes=None):
    if layout.key!="fm24":
        raise RuntimeError("GAME_MATCH Locator suporta apenas o FM24.")
    base=module.base_address
    roots,anchor_info=anchors(reader,layout,module)
    direct=connected_candidates(reader,roots,base)
    candidates={}
    for addr,origin in direct:
        candidates.setdefault(addr,set()).add(origin)
    scan_info={"status":"not_needed"}
    if not any(read_match(reader,addr,base) for addr in candidates):
        if regions is None or read_bytes is None:
            scan_info={"status":"not_available"}
        else:
            scanned,stats=scan_regions(reader,base,regions,read_bytes)
            scan_info={"status":"completed",**stats,"candidate_headers_seen":len(scanned)}
            for addr in scanned:
                candidates.setdefault(addr,set()).add("bounded_private_memory_vtable_scan")
    results=[]
    for addr,origins in candidates.items():
        details=read_match(reader,addr,base)
        if details is None:
            continue
        results.append({"candidate_id":len(results)+1,
                        "discovery_sources":sorted(origins),**details})
    # Strip all absolute process memory addresses from the report.
    return {
        "anchor_summary":anchor_info,
        "target_vtable_rva":hex(GAME_MATCH_VTABLE_RVA),
        "direct_candidates":len(direct),
        "scan":scan_info,
        "plausible_candidates":results,
        "plausible_candidate_count":len(results),
        "live_score_confirmed":False,
        "caution":"Golos sao apenas contadores candidatos. O Harness le estes campos em simulacoes; a instancia do relvado e a sua identidade nao estao provadas. Nao publicar marcador automaticamente.",
    }


def self_test():
    class Obj: pass
    class Fake:
        def __init__(self):self.mem={};self.process=self
        def bytes(self,a,n):
            for start,data in self.mem.items():
                offset=a-start
                if 0<=offset and offset+n<=len(data):
                    return data[offset:offset+n]
            return None
        def ptr(self,a):
            raw=self.bytes(a,8)
            return struct.unpack("<Q",raw)[0] if raw else None
    base=0x10000000
    f=Fake()
    match=0x500000
    home=0x600000
    away=0x700000
    raw=bytearray(MATCH_TEAM_AWAY+8)
    struct.pack_into("<Q",raw,0,base+GAME_MATCH_VTABLE_RVA)
    struct.pack_into("<Q",raw,MATCH_TEAM_HOME,home)
    struct.pack_into("<Q",raw,MATCH_TEAM_AWAY,away)
    struct.pack_into("<I",raw,MATCH_CLOCK,12*240)
    struct.pack_into("<I",raw,MATCH_FLAGS,0)
    f.mem[match]=bytes(raw)
    team1=bytearray(0x250);team1[MATCH_TEAM_GOALS]=1
    team2=bytearray(0x250);team2[MATCH_TEAM_GOALS]=2
    f.mem[home]=bytes(team1)
    f.mem[away]=bytes(team2)
    result=read_match(f,match,base)
    assert result and result["candidate_counters"]==[1,2]
    assert result["minute_from_ticks"]==12
    assert not result["live_score_confirmed"]
    assert read_match(f,match+8,base) is None
    region=Obj();region.base_address=0x4FF000;region.size=0x20000;region.type=0x20000
    def memread(proc,a,n):
        return f.bytes(a,n)
    # Independent fake chunk, with a vtable match at a proper qword boundary.
    region.base_address=match;region.size=8
    found,stats=scan_regions(f,base,[region],memread)
    assert found==[match] and stats["bytes_examined"]==8
    # A discovered score is not evidence that the object belongs to the shown fixture.
    print("GAME_MATCH Locator self-test OK: header, two teams, goal bytes, clock, bounded scan.")


def main():
    parser=argparse.ArgumentParser(description="FMODD GAME_MATCH Locator | apenas leitura")
    parser.add_argument("--out",type=Path)
    parser.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if sys.platform!="win32":
        parser.error("O diagnostico requer Windows.")
    print("FMODD GAME_MATCH LOCATOR | leitura de memoria, sem modificacoes ao FM24")
    print("Abre o relvado de uma partida, PAUSA, e pressiona ENTER.")
    input("ENTER para iniciar a procura limitada do GAME_MATCH: ")
    from fm_collector.win32 import iter_readable_regions,read_process_memory
    with open_supported_reader() as (_path,layout,module,reader):
        doc=inspect(reader,layout,module,
                    iter_readable_regions(reader.process),read_process_memory)
    doc.update({
        "schema_version":1,
        "type":"fmodd_game_match_locator",
        "created_at":datetime.now().isoformat(timespec="seconds"),
        "reference":"PhilipArmstead/FM-24-Match-Harness src/dll/game.h + match.c",
        "read_only":True,
        "historical_offsets_confirmed_live":False,
    })
    path=args.out or (
        Path(os.environ.get("USERPROFILE") or Path.home()) /
        "Documents" / "FMODD-Live-Diagnostics" /
        f"fmodd_game_match_locator_{datetime.now():%Y%m%d_%H%M%S}.json"
    )
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(doc,ensure_ascii=False,indent=2),encoding="utf-8")
    print("Relatorio criado:",path)
    print("Candidatos plausiveis:",doc["plausible_candidate_count"])
    print("Nota: ainda nao e um marcador confirmado. Envia-me o JSON.")
    return 0


if __name__=="__main__":
    try:raise SystemExit(main())
    except KeyboardInterrupt:raise SystemExit(130)
    except Exception as exc:
        import traceback
        print("Falha na inspecao:",exc,flush=True)
        traceback.print_exc()
        try:input("Pressiona ENTER para fechar: ")
        except (KeyboardInterrupt,EOFError):pass
        raise SystemExit(1)
