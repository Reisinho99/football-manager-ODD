"""FMODD Structural Inspector — targeted, read-only FM24 native object links.

This does NOT discover scoreboard renderer code or publish a live score.
Roots: validated GAME_MATCH_SESSION objects and their validated +0x28 viewer
pointer vector. Only objects directly linked from these anchors are sampled.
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

SESSION_BYTES = 4096
MAX_SESSIONS = 4
MAX_VIEWERS = 24
MAX_LINKS_PER_OBJECT = 64
MAX_DEPTH = 2
NODE_BYTES = 256
MAX_NODES = 320


def u64(data, at=0):
    return struct.unpack_from("<Q", data, at)[0]


def valid_pointer(p):
    return isinstance(p, int) and 0x10000 <= p <= 0x7FFFFFFFFFFF


def typed_object(reader, address, module, layout):
    if not valid_pointer(address):
        return None
    vtable = reader.ptr(address)
    if not vtable:
        return None
    expected = {
        "game_match_session": layout.game_match_session_vtable_rva,
        "fixture": layout.fixture_vtable_rva,
        "fixture_result": layout.fixture_result_vtable_rva,
        "team": layout.team_vtable_rva,
    }
    kind = next(
        (name for name, rva in expected.items()
         if rva is not None and vtable == module.base_address + rva),
        "unknown",
    )
    # Do not expose absolute addresses or unknown arbitrary pointer values.
    relative = vtable - module.base_address
    module_size = getattr(module, "size", None) or getattr(module, "size_of_image", None)
    if not isinstance(module_size, int) or module_size <= 0:
        module_size = 0x8000000
    return {
        "kind": kind,
        "vtable_rva": hex(relative) if 0 <= relative < module_size else None,
    }


def vector_pointers(reader, address, *, max_items):
    header = reader.bytes(address, 24)
    info = decode_vector_header(
        header, 8, max_items, max_items, allow_null_empty=True
    ) if header and len(header) == 24 else None
    if info is None:
        return {"status": "invalid", "count": None}, []
    begin, end, _capacity, count, _capacity_count = info
    if count > max_items:
        return {"status": "too_many", "count": count}, []
    if not count:
        return {"status": "empty", "count": 0}, []
    raw = reader.bytes(begin, count * 8)
    if not raw or len(raw) != count * 8:
        return {"status": "unreadable", "count": count}, []
    entries = [item[0] for item in struct.iter_unpack("<Q", raw)]
    return {"status": "ok", "count": count}, entries


def native_sessions(reader, layout, module):
    manager = reader.ptr(module.base_address + layout.match_session_pointer_rva)
    if not manager or reader.ptr(manager) != (
        module.base_address + layout.match_session_vtable_rva
    ):
        raise RuntimeError("MATCH_SESSION_MANAGER nao validado.")
    vector, addresses = vector_pointers(
        reader, manager + 8, max_items=MAX_SESSIONS
    )
    if vector["status"] not in {"ok", "empty"}:
        raise RuntimeError("Vector de sessoes invalido: " + vector["status"])
    active = [
        addr for addr in addresses
        if reader.ptr(addr) == module.base_address + layout.game_match_session_vtable_rva
    ]
    if not active:
        raise RuntimeError(
            "Nao existe GAME_MATCH_SESSION valida. Abre o relvado da partida."
        )
    return active, vector


def short_vector_event_summary(reader, result_addr, layout):
    """Only for confirmed typed FIXTURE_RESULT reached from a typed FIXTURE."""
    head = reader.bytes(result_addr, 0x80)
    if not head or len(head) != 0x80:
        return {"status": "unreadable"}
    h = head[layout.result_home_goals_offset]
    a = head[layout.result_away_goals_offset]
    if h > 30 or a > 30:
        return {"status": "implausible_goals"}
    root = reader.ptr(result_addr + layout.result_event_root_offset)
    if not valid_pointer(root):
        return {"status": "no_event_root", "candidate_goals": [h, a]}
    # Unlike pointer vectors, goal-event records are compact <IHH> records.
    raw = reader.bytes(root, 24)
    if not raw or len(raw) != 24:
        return {"status": "unreadable_vector", "candidate_goals": [h, a]}
    begin, end, capacity = struct.unpack("<QQQ", raw)
    record_size = layout.result_event_record_size
    if not (
        valid_pointer(begin) and begin <= end <= capacity
        and record_size == 8 and 0 <= end - begin <= 8 * 64
        and (end-begin) % record_size == 0
    ):
        return {"status": "invalid_vector", "candidate_goals": [h, a]}
    count = (end - begin)//8
    block = reader.bytes(begin, count * 8) if count else b""
    if block is None or len(block) != count * 8:
        return {"status": "unreadable_events", "candidate_goals": [h, a]}
    home = away = excluded = 0
    minutes = []
    for scorer, flags, minute_code in struct.iter_unpack("<IHH", block):
        if flags & 0x400:
            excluded += 1
            continue
        if flags & 1:
            away += 1
        else:
            home += 1
        minutes.append(minute_code & 0xff)
    return {
        "status": "parsed_unconfirmed_live",
        "candidate_goals": [h, a],
        "event_count": count,
        "event_sides": [home, away],
        "excluded_flag_0x400": excluded,
        "event_counts_match_candidate_goals": [home, away] == [h, a],
        "event_minutes": minutes[:20],
    }


def inspect_fixture(reader, address, layout, module):
    info = typed_object(reader, address, module, layout)
    if not info or info["kind"] != "fixture":
        return None
    blob = reader.bytes(address, 0x80)
    if not blob or len(blob) != 0x80:
        return {"status": "unreadable"}
    home, away, result_or_state, competition = struct.unpack_from("<QQQQ", blob, 8)
    if any(not valid_pointer(p) for p in (home, away, competition)):
        return {"status": "invalid_required_refs"}
    types = [
        typed_object(reader, ptr, module, layout)
        for ptr in (home, away, competition)
    ]
    if types[0] is None or types[1] is None:
        return {"status": "unknown_team_references"}
    result_type = typed_object(reader, result_or_state, module, layout)
    result = {
        "status": "typed_fixture_reference",
        "team_types": [types[0]["kind"], types[1]["kind"]],
        "competition_type": types[2]["kind"] if types[2] else None,
        "result_or_state": result_type,
        "result_or_state_available": bool(result_type),
    }
    if result_type and result_type["kind"] == "fixture_result":
        # Verify the linked result points at these *same* team objects.
        raw = reader.bytes(result_or_state, 0x80)
        match = bool(
            raw and len(raw) == 0x80
            and u64(raw, 8) == home and u64(raw, 16) == away
        )
        result["result_team_pointers_match_fixture"] = match
        if match:
            result["events"] = short_vector_event_summary(
                reader, result_or_state, layout
            )
    return result


def inspect_graph(reader, layout, module):
    sessions, manager_vector = native_sessions(reader, layout, module)
    outputs = []
    for session_index, session in enumerate(sessions):
        viewer_vector, viewers = vector_pointers(
            reader, session + 0x28, max_items=MAX_VIEWERS
        )
        roots = [("session", session)]
        viewer_types = []
        for i, pointer in enumerate(viewers):
            kind = typed_object(reader, pointer, module, layout)
            viewer_types.append({
                "index": i, "valid": bool(kind), "type": kind
            })
            if kind:
                roots.append((f"viewer_{i}", pointer))

        seen = set()
        queue = [(label, addr, 0) for label, addr in roots]
        scanned = 0
        typed_fixtures = []
        fixture_kinds = {}
        node_type_counts = {}
        edges = 0
        while queue and scanned < MAX_NODES:
            path, address, depth = queue.pop(0)
            if address in seen:
                continue
            seen.add(address)
            kind = typed_object(reader, address, module, layout)
            if not kind:
                continue
            node_type_counts[kind["kind"]] = (
                node_type_counts.get(kind["kind"], 0) + 1
            )
            if kind["kind"] == "fixture":
                detail = inspect_fixture(reader, address, layout, module)
                if detail:
                    typed_fixtures.append({
                        "path": path, "detail": detail
                    })
            raw = reader.bytes(address, SESSION_BYTES if depth == 0 else NODE_BYTES)
            scanned += 1
            if not raw or depth >= MAX_DEPTH:
                continue
            per_node = 0
            for offset in range(8, len(raw)-7, 8):
                if per_node >= MAX_LINKS_PER_OBJECT:
                    break
                target = u64(raw, offset)
                if not valid_pointer(target) or target in seen:
                    continue
                target_info = typed_object(reader, target, module, layout)
                if not target_info:
                    continue
                # Only typed fixture / result objects or recognized/limited
                # pointer-like graph nodes. Avoid revisiting huge object pools.
                if target_info["vtable_rva"] is None:
                    continue
                per_node += 1
                edges += 1
                if target_info["kind"] in {"fixture", "fixture_result"}:
                    fixture_kinds[target_info["kind"]] = (
                        fixture_kinds.get(target_info["kind"], 0) + 1
                    )
                if len(queue) + scanned < MAX_NODES:
                    queue.append((f"{path}+{offset:#x}", target, depth + 1))
        outputs.append({
            "session_index": session_index,
            "viewer_vector": viewer_vector,
            "viewer_element_types": viewer_types,
            "visited_nodes": scanned,
            "directed_edges_examined": edges,
            "object_type_counts": node_type_counts,
            "typed_fixture_links": typed_fixtures[:16],
            "typed_fixture_link_count": len(typed_fixtures),
            "typed_result_references_seen": fixture_kinds.get("fixture_result", 0),
            "note": (
                "No viewer object is proven to be the native scoreboard; "
                "typed paths are structural evidence only."
            ),
        })
    return {
        "manager_vector": manager_vector,
        "validated_sessions": len(sessions),
        "sessions": outputs,
        "read_only": True,
    }


def inspect_once(reader, layout, module):
    first = inspect_graph(reader, layout, module)
    # Detect background object churn without retaining full memory dumps.
    time.sleep(0.20)
    second = inspect_graph(reader, layout, module)
    first["stable_summary"] = first["sessions"] == second["sessions"]
    first["stable_session_count"] = (
        first["validated_sessions"] == second["validated_sessions"]
    )
    first["warning"] = (
        None if first["stable_summary"] else
        "Structure changed between reads; inspect this snapshot cautiously."
    )
    return first


def self_test():
    class Fake:
        def __init__(self):
            self.memory = {}
            self.ptrs = {}
        def ptr(self, a):
            return self.ptrs.get(a)
        def bytes(self, a, n):
            for start, data in self.memory.items():
                offset = a - start
                if 0 <= offset and offset + n <= len(data):
                    return data[offset:offset+n]
            return None
    class Obj:
        pass
    module = Obj()
    module.base_address = 0x10000000
    module.size = 0x8000000
    layout = Obj()
    layout.match_session_pointer_rva = 0x1000
    layout.match_session_vtable_rva = 0x2000
    layout.game_match_session_vtable_rva = 0x3000
    layout.fixture_vtable_rva = 0x4000
    layout.fixture_result_vtable_rva = 0x5000
    layout.team_vtable_rva = 0x6000
    layout.result_home_goals_offset = 0x64
    layout.result_away_goals_offset = 0x68
    layout.result_event_root_offset = 0x70
    layout.result_event_record_size = 8
    f = Fake()
    f.ptrs[module.base_address+0x1000] = 0x200000
    f.ptrs[0x200000] = module.base_address+0x2000
    f.memory[0x200008] = struct.pack("<QQQ", 0x210000, 0x210008, 0x210008)
    f.memory[0x210000] = struct.pack("<Q", 0x300000)
    f.ptrs[0x300000] = module.base_address+0x3000
    session = bytearray(SESSION_BYTES)
    struct.pack_into("<Q",session,0x100,0x400000)
    struct.pack_into("<QQQ",session,0x28,0x350000,0x350008,0x350008)
    f.memory[0x300000] = bytes(session)
    f.memory[0x350000] = struct.pack("<Q",0x360000)
    f.ptrs[0x360000] = module.base_address+0x7000
    f.memory[0x360000] = bytes(NODE_BYTES)
    f.ptrs[0x400000] = module.base_address+0x4000
    fixture = bytearray(NODE_BYTES)
    struct.pack_into("<QQQQ",fixture,8,0x410000,0x420000,0x430000,0x440000)
    f.memory[0x400000] = bytes(fixture)
    f.ptrs[0x410000] = module.base_address+0x6000
    f.ptrs[0x420000] = module.base_address+0x6000
    f.ptrs[0x430000] = module.base_address+0x5000
    f.ptrs[0x440000] = module.base_address+0x8000
    result = bytearray(0x80)
    struct.pack_into("<QQ",result,8,0x410000,0x420000)
    result[0x64]=1
    result[0x68]=1
    f.ptrs[0x430070] = 0x460000
    f.memory[0x460000] = struct.pack("<QQQ",0x470000,0x470010,0x470010)
    f.memory[0x470000] = (
        struct.pack("<IHH",100,0,20)+struct.pack("<IHH",101,1,29)
    )
    f.memory[0x430000] = bytes(result)
    info = inspect_graph(f,layout,module)
    assert info["validated_sessions"] == 1
    session_info = info["sessions"][0]
    assert session_info["viewer_vector"]["count"] == 1
    assert session_info["typed_fixture_link_count"] == 1
    linked = session_info["typed_fixture_links"][0]["detail"]
    assert linked["result_team_pointers_match_fixture"]
    assert linked["events"]["event_sides"] == [1,1]
    struct.pack_into("<Q", result, 0x10, 0x410000)
    f.memory[0x430000] = bytes(result)
    assert not inspect_fixture(f, 0x400000,layout,module)[
        "result_team_pointers_match_fixture"
    ]
    print("Structural Inspector self-test OK: manager, viewer, fixture, result, goals, mismatched team rejection.")


def main():
    parser = argparse.ArgumentParser(description="FMODD Structural Inspector (read only)")
    parser.add_argument("--out",type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if sys.platform != "win32":
        parser.error("Requer Windows.")
    print("FMODD STRUCTURAL INSPECTOR | apenas leitura | nenhuma alteracao ao FM24")
    print("Abre o relvado de uma partida, PAUSA, e pressiona ENTER.")
    input("ENTER para inspecionar a estrutura nativa: ")
    with open_supported_reader() as (_path, layout, module, reader):
        if layout.key != "fm24":
            raise RuntimeError("Apenas FM24 e suportado.")
        doc = inspect_once(reader, layout, module)
    doc.update({
        "schema_version": 1,
        "type": "fmodd_structural_inspector",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "prior_probe_evidence": {
            "probes": [8, 9, 10, 11],
            "previous_confirmed_live_score_offsets": 0,
        },
        "caution": (
            "Structural links only. Even if a typed fixture result is found, "
            "no live scoreboard is published or confirmed. No addresses, "
            "team names, player names or memory dumps exported."
        ),
    })
    destination = args.out or (
        Path(os.environ.get("USERPROFILE") or Path.home()) /
        "Documents" / "FMODD-Live-Diagnostics" /
        f"fmodd_structural_inspector_{datetime.now():%Y%m%d_%H%M%S}.json"
    )
    destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_text(
        json.dumps(doc,ensure_ascii=False,indent=2),encoding="utf-8"
    )
    print("Inspecao guardada:", destination)
    for result in doc["sessions"]:
        print(
            "Sessao",result["session_index"],
            "| viewers", result["viewer_vector"]["count"],
            "| fixtures relacionadas", result["typed_fixture_link_count"],
        )
    print("Envia-me o JSON para avaliarmos as ligacoes identificadas.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception as exc:
        import traceback
        print("Falha na inspecao:",exc,flush=True)
        traceback.print_exc()
        try:
            input("Pressiona ENTER para fechar: ")
        except (KeyboardInterrupt,EOFError):
            pass
        raise SystemExit(1)
