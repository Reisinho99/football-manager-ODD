"""Read-only FM24 viewer state checkpoints for goal-score correlation.

A user records the visible scoreboard at each paused checkpoint. Only validated
active match viewer objects and bounded first-level references are captured.
No process writes, code injection, or automatic score claims.
"""
from __future__ import annotations
import argparse
import json
import struct
import sys
from datetime import datetime
from pathlib import Path
from fm_collector.win32 import open_process
from tools.initial_data_audit import Reader, select_process_layout

VIEWER_BYTES = 1024
SESSION_BYTES = 512
TARGET_BYTES = 256
MAX_TARGETS = 32
MAX_SESSIONS = 8
MAX_VIEWERS = 8

def read_vec(reader, addr, offset, cap):
    data = reader.bytes(addr + offset, 24)
    if not data or len(data) != 24:
        raise RuntimeError("vector header unreadable")
    start, end, limit = struct.unpack("<QQQ", data)
    if start == end == limit == 0:
        return []
    if not (0 < start <= end <= limit and (end-start)%8 == 0
            and (limit-start)%8 == 0 and (end-start)//8 <= cap):
        raise RuntimeError("vector header invalid")
    raw = reader.bytes(start, end-start)
    if raw is None or len(raw) != end-start:
        raise RuntimeError("vector entries unreadable")
    return [v for (v,) in struct.iter_unpack("<Q", raw)]

def get_viewers(reader, layout, base):
    manager = reader.ptr(base + layout.match_session_pointer_rva)
    if not manager or reader.ptr(manager) != base + layout.match_session_vtable_rva:
        raise RuntimeError("match session manager not validated")
    found = []
    for session in read_vec(reader, manager, 8, MAX_SESSIONS):
        if not session or reader.ptr(session) != base + layout.game_match_session_vtable_rva:
            continue
        for viewer in read_vec(reader, session, 0x28, MAX_VIEWERS):
            if viewer and reader.ptr(viewer + 8) == session:
                found.append((session, viewer))
    return found

def blob(reader, address, n):
    raw = reader.bytes(address, n)
    return raw.hex() if raw is not None and len(raw) == n else None

def snapshot(reader, session, viewer):
    result = {"session": blob(reader, session, SESSION_BYTES),
              "viewer": blob(reader, viewer, VIEWER_BYTES), "references": {}}
    raw = reader.bytes(viewer, VIEWER_BYTES)
    if raw is None or len(raw) != VIEWER_BYTES:
        return result
    # Follow a bounded set of aligned, readable one-hop references only.
    seen = {session, viewer}
    for off in range(0, min(VIEWER_BYTES, 0x200), 8):
        if len(result["references"]) >= MAX_TARGETS:
            break
        address = struct.unpack_from("<Q", raw, off)[0]
        if address in seen or address < 0x10000 or address >= 0x0000800000000000:
            continue
        candidate = blob(reader, address, TARGET_BYTES)
        if candidate is None:
            continue
        seen.add(address)
        result["references"]["viewer+0x%03x" % off] = {
            "pointer": hex(address), "hex": candidate}
    return result

def score(text):
    parts = text.strip().replace(":", "-").split("-")
    if len(parts) != 2:
        raise ValueError("usa o formato 0-0 ou 1-0")
    home, away = [int(p.strip()) for p in parts]
    if not (0 <= home <= 30 and 0 <= away <= 30):
        raise ValueError("resultado fora do intervalo 0..30")
    return home, away

def candidates(steps):
    if len(steps) < 2 or len({(p["home"],p["away"]) for p in steps}) < 2:
        return []
    result = []
    keys = ["session", "viewer"]
    keys += sorted(set.intersection(*[
        set(s["data"]["references"]) for s in steps
    ]))
    for key in keys:
        records = []
        for s in steps:
            if key in ("session", "viewer"):
                content = s["data"][key]
            else:
                content = s["data"]["references"][key]["hex"]
            if not content:
                break
            records.append((bytes.fromhex(content), s["home"], s["away"]))
        if len(records) != len(steps):
            continue
        length = min(len(p[0]) for p in records)
        for width in (1,2,4):
            for i in range(0,length-width+1):
                for gap in (1,2,4,8,12,16,24,32):
                    if i+gap+width > length: continue
                    for orientation in ("home_away","away_home"):
                        matched = True
                        for data,h,a in records:
                            x = int.from_bytes(data[i:i+width],"little")
                            y = int.from_bytes(data[i+gap:i+gap+width],"little")
                            if orientation == "home_away":
                                if (x,y)!=(h,a): matched=False; break
                            elif (x,y)!=(a,h): matched=False; break
                        if matched:
                            result.append({"object":key,"first_offset":hex(i),
                                "second_offset":hex(i+gap),"width":width,
                                "orientation":orientation})
                            if len(result)>=200: return result
    return result

def main():
    parser = argparse.ArgumentParser(description="FMODD Viewer Probe: read-only paused scoreboard checkpoints")
    parser.add_argument("--checkpoints", type=int, default=3, choices=(2,3,4))
    args=parser.parse_args()
    pid, exe, layout = select_process_layout()
    if layout.key != "fm24":
        raise RuntimeError("Apenas FM24 e suportado.")
    report={"schema_version":1,"type":"fmodd_viewer_checkpoint_probe",
            "created_at":datetime.now().isoformat(timespec="seconds"),
            "read_only":True, "pid":pid, "layout":layout.key,
            "checkpoints":[]}
    with open_process(pid) as process:
        module=layout.module(process)
        if not module:
            raise RuntimeError("Modulo FM24 nao encontrado")
        reader=Reader(process,module.base_address,layout)
        for index in range(args.checkpoints):
            print("\nCheckpoint %d/%d" % (index+1,args.checkpoints))
            print("Pausa a partida no FM24 e confirma o marcador visivel.")
            visible=input("Resultado visivel, exemplo 0-0 (ou Enter para terminar): ").strip()
            if not visible:
                if index < 2: raise RuntimeError("Sao necessarios pelo menos dois checkpoints.")
                break
            try: home,away=score(visible)
            except ValueError as error:
                print("Resultado invalido:",error)
                raise
            found=get_viewers(reader,layout,module.base_address)
            if len(found) != 1:
                raise RuntimeError("Esperada exatamente uma visualizacao ativa, encontradas %d" % len(found))
            session,viewer=found[0]
            data=snapshot(reader,session,viewer)
            report["checkpoints"].append({
                "index":index,"captured_at":datetime.now().isoformat(timespec="seconds"),
                "home":home,"away":away,
                "session_address":hex(session),"viewer_address":hex(viewer),
                "data":data})
            print("Captura %d registada (%d referencias)." % (index+1,len(data["references"])))
            if index+1 < args.checkpoints:
                print("Retoma a partida ate o marcador mudar, pausa, e volta aqui.")
    report["matches"]=candidates(report["checkpoints"])
    report["score_changed"]=len({(x["home"],x["away"]) for x in report["checkpoints"]})>1
    output=Path.home()/"Documents"/"FMODD-Live-Diagnostics"
    output.mkdir(parents=True,exist_ok=True)
    path=output/("viewer_probe_"+datetime.now().strftime("%Y%m%d_%H%M%S")+".json")
    path.write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding="utf-8")
    print("\nRelatorio guardado:",path)
    print("Candidatos:",len(report["matches"]))
    print("ATENCAO: correspondencias nao comprovam que os campos sejam golos.")

if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("Erro no diagnostico:",exc,file=sys.stderr)
        sys.exit(1)
