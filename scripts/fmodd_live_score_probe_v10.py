"""FM24 Score Probe 10 — correlate paused scoreboard checkpoints with native memory.

Research-only, no writes. The user manually records known scorelines while the
FM24 match viewer is paused. The tool samples bounded session and two-level
pointer graph targets and searches for pairs of small integers that agree across
checkpoints. Does not publish a live score or alter market odds.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
import time
from datetime import datetime
from pathlib import Path

from fm_collector.win32 import iter_readable_regions, read_process_memory
from tools.preview_cup_odds import (
    decode_vector_header, open_supported_reader, read_match_engine_state_from_reader,
)

MAX_SESSIONS = 4
SESSION_BYTES = 4096
TARGET_BYTES = 512
MAX_TARGETS = 320
MAX_SECOND_LEVEL_PER_PARENT = 12
MAX_FIRST_LEVEL = 96
SECOND_LEVEL_BYTES = 256
MAX_SCORE = 30
MAX_CHECKPOINTS = 10
FIELD_GAPS = (1, 2, 4, 8, 12, 16, 24, 32, 48, 64)
WIDTHS = (1, 2, 4)


def native_sessions(reader, layout, base):
    manager_rva = layout.match_session_pointer_rva
    manager_vtable_rva = layout.match_session_vtable_rva
    game_vtable_rva = getattr(layout, "game_match_session_vtable_rva", None)
    if None in (manager_rva, manager_vtable_rva, game_vtable_rva):
        raise RuntimeError("Não existe layout de sessões para este FM24.")
    manager = reader.ptr(base + manager_rva)
    if not manager or reader.ptr(manager) != base + manager_vtable_rva:
        raise RuntimeError("Gestor de sessões FM24 não identificado.")
    raw = reader.bytes(manager + 8, 24)
    header = decode_vector_header(raw, 8, 4096, 4096, allow_null_empty=True) if raw else None
    if header is None or header[3] < 1:
        raise RuntimeError("É necessário estar dentro de uma partida ativa.")
    count = min(header[3], MAX_SESSIONS)
    slots = reader.bytes(header[0], count * 8)
    if slots is None or len(slots) != count * 8:
        raise RuntimeError("Não foi possível ler o vetor de sessões.")
    return [address for (address,) in struct.iter_unpack("<Q", slots)
            if address and reader.ptr(address) == base + game_vtable_rva]


def readable_region(regions, address, size):
    return any(region.base_address <= address
               and address + size <= region.base_address + region.size
               for region in regions)


def _valid_pointer(pointer, regions, size):
    return (
        0x10000 <= pointer <= 0x7FFFFFFFFFFF
        and readable_region(regions, pointer, size)
    )


def capture(reader, layout, base, regions):
    """Bounded two-level graph, rooted only at validated native sessions.

    Keys are paths of offsets from sessions, not process addresses.
    Do not traverse unrelated memory, dereference pointers inside any
    suspected text data, or save the raw blocks.
    """
    sessions = native_sessions(reader, layout, base)
    blocks = {}
    stats = {
        "validated_sessions": len(sessions), "read_failures": 0,
        "pointer_slots_examined": 0, "pointer_targets_unreadable": 0,
        "level_one_blocks": 0, "level_two_blocks": 0,
        "max_graph_depth": 2,
    }
    # Keep path identity; a duplicate target may have two meaningful paths.
    visited_addresses = set(sessions)
    frontier = []
    for index, address in enumerate(sessions):
        raw = read_process_memory(reader.process, address, SESSION_BYTES)
        if raw is None or len(raw) != SESSION_BYTES:
            stats["read_failures"] += 1
            continue
        key = f"session_{index}"
        blocks[key] = raw
        frontier.append((key, raw, 1))
    first_level = 0
    while frontier and len(blocks) < MAX_TARGETS + len(sessions):
        key, blob, depth = frontier.pop(0)
        if depth == 1 and first_level >= MAX_FIRST_LEVEL:
            continue
        max_children = MAX_FIRST_LEVEL if depth == 1 else MAX_SECOND_LEVEL_PER_PARENT
        children = 0
        # Session slots follow the vtable. Other nodes are scanned at
        # naturally aligned 8-byte pointer boundaries.
        for offset in range(8, len(blob) - 7, 8):
            if children >= max_children or len(blocks) >= MAX_TARGETS + len(sessions):
                break
            if depth == 1 and first_level >= MAX_FIRST_LEVEL:
                break
            stats["pointer_slots_examined"] += 1
            pointer = struct.unpack_from("<Q", blob, offset)[0]
            target_size = TARGET_BYTES if depth == 1 else SECOND_LEVEL_BYTES
            if pointer in visited_addresses or not (
                0x10000 <= pointer <= 0x7FFFFFFFFFFF
            ):
                continue
            if not _valid_pointer(pointer, regions, target_size):
                stats["pointer_targets_unreadable"] += 1
                continue
            visited_addresses.add(pointer)
            target = read_process_memory(reader.process, pointer, target_size)
            if target is None or len(target) != target_size:
                stats["read_failures"] += 1
                continue
            child_key = f"{key}_ptr_{offset:#x}"
            blocks[child_key] = target
            children += 1
            if depth == 1:
                stats["level_one_blocks"] += 1
                first_level += 1
                frontier.append((child_key, target, 2))
            else:
                stats["level_two_blocks"] += 1
    stats["graph_blocks_total"] = len(blocks)
    return blocks, stats


def score_prompt(index):
    while True:
        prompt = (
            f"Checkpoint {index}/{MAX_CHECKPOINTS}: PAUSA o FM24 e escreve o "
            "marcador mostrado (ex.: 0-0, 1-0, 1-1). ENTER vazio termina: "
        )
        text = input(prompt).strip()
        if not text:
            return None
        match = re.fullmatch(r"(\d{1,2})\s*[-:]\s*(\d{1,2})", text)
        if match and all(int(part) <= MAX_SCORE for part in match.groups()):
            return tuple(map(int, match.groups()))
        print("Formato inválido. Exemplo: 1-0. Não uses nomes de equipas.")


def find_pair_candidates(checkpoints):
    """Across all checkpoints: same target, encoding, ordered pair and gap.

    All scores must match. Also require a genuine score change across the
    checkpoints. This does not prove a candidate is the game's true score.
    """
    distinct = set(tuple(item["score"]) for item in checkpoints)
    if len(distinct) < 2:
        return [], "É preciso pelo menos uma mudança real de marcador."
    shared = set.intersection(*(set(item["_blocks"]) for item in checkpoints))
    result = []
    for key in sorted(shared):
        buffers = [item["_blocks"][key] for item in checkpoints]
        shortest = min(map(len, buffers))
        for width in WIDTHS:
            for gap in FIELD_GAPS:
                for offset in range(0, shortest - gap - width + 1):
                    if width > 1 and (offset % width or (offset + gap) % width):
                        continue
                    a = [int.from_bytes(blob[offset:offset+width], "little") for blob in buffers]
                    if any(value != score[0] for value, score in
                           zip(a, (item["score"] for item in checkpoints))):
                        continue
                    b = [int.from_bytes(blob[offset+gap:offset+gap+width], "little") for blob in buffers]
                    if any(value != score[1] for value, score in
                           zip(b, (item["score"] for item in checkpoints))):
                        continue
                    result.append({
                        "target": key, "home_offset": hex(offset),
                        "away_offset": hex(offset + gap), "integer_width": width,
                        "gap_bytes": gap, "orientation": "home_then_away",
                        "matched_checkpoints": len(checkpoints),
                    })
    return result[:200], ("Candidatos truncados em 200." if len(result) > 200 else None)



def individual_score_candidates(checkpoints, side, base, result_vtable_rva):
    """Report one side at a time: separate structs are valid outcomes.

    Require the side's score to genuinely change. A constant zero is not
    evidence. Keep candidates only when every checkpoint matches.
    """
    if len(checkpoints) < 2:
        return []
    expected = [entry["score"][side] for entry in checkpoints]
    if len(set(expected)) < 2:
        return []
    shared = set.intersection(*(set(item["_blocks"]) for item in checkpoints))
    hits = []
    for key in sorted(shared):
        buffers = [entry["_blocks"][key] for entry in checkpoints]
        size = min(map(len, buffers))
        vtable = struct.unpack_from("<Q", buffers[0], 0)[0] if size >= 8 else 0
        known_result_type = vtable == base + result_vtable_rva
        for width in WIDTHS:
            for offset in range(0, size - width + 1):
                if width > 1 and offset % width:
                    continue
                values = [int.from_bytes(blob[offset:offset+width], "little")
                          for blob in buffers]
                if values != expected:
                    continue
                hits.append({
                    "target": key,
                    "offset": hex(offset),
                    "width": width,
                    "side": "home" if side == 0 else "away",
                    "matches_known_fixture_result_vtable": known_result_type,
                    "matches_declared_result_goal_offset": (
                        offset == (0x64 if side == 0 else 0x69)
                        or offset == (0x64 if side == 0 else 0x68)
                    ),
                    "matched_checkpoints": len(checkpoints),
                })
    return hits[:200]


def known_result_structures(checkpoints, base, result_vtable_rva, layout):
    """Inspect only already-captured validated pointer targets.

    This is not a memory-wide scan and will not expose teams/results
    unrelated to the currently selected match session.
    """
    output = []
    offset_home = layout.result_home_goals_offset
    offset_away = layout.result_away_goals_offset
    for index, checkpoint in enumerate(checkpoints):
        for key, blob in checkpoint["_blocks"].items():
            if len(blob) < max(offset_home, offset_away) + 1:
                continue
            if struct.unpack_from("<Q", blob, 0)[0] != base + result_vtable_rva:
                continue
            output.append({
                "checkpoint": index + 1,
                "target": key,
                "home_field": int(blob[offset_home]),
                "away_field": int(blob[offset_away]),
                "agrees_with_user": [
                    int(blob[offset_home]), int(blob[offset_away])
                ] == list(checkpoint["score"]),
                "home_offset": hex(offset_home),
                "away_offset": hex(offset_away),
            })
    return output



def score_transition_report(checkpoints):
    """Explain which score axes actually changed in sampled match history."""
    transitions = []
    for before, after in zip(checkpoints, checkpoints[1:]):
        old, new = before["score"], after["score"]
        transitions.append({
            "from": f"{old[0]}-{old[1]}",
            "to": f"{new[0]}-{new[1]}",
            "delta_home": new[0] - old[0],
            "delta_away": new[1] - old[1],
            "reversal": new[0] < old[0] or new[1] < old[1],
        })
    return transitions


def cross_side_validation(checkpoints, side, field_candidates):
    """Rank evidence, never turn correlation into a claimed live score.

    A side is 'multi_change' only if it changes at least twice. An
    alternate-side transition provides negative-control observations.
    """
    values = [item["score"][side] for item in checkpoints]
    changes = sum(a != b for a, b in zip(values, values[1:]))
    other = [item["score"][1 - side] for item in checkpoints]
    other_changes = sum(a != b for a, b in zip(other, other[1:]))
    reversals = sum(a > b for a, b in zip(values, values[1:]))
    return {
        "side": "home" if side == 0 else "away",
        "own_score_changes": changes,
        "opponent_score_changes": other_changes,
        "own_score_reversals": reversals,
        "candidate_count": len(field_candidates),
        "strength": (
            "none" if not field_candidates else
            "multi_change_with_negative_controls" if changes >= 2 and other_changes > 0 else
            "multi_change" if changes >= 2 else "weak_single_change"
        ),
        "confirmed": False,
        "requires_independent_match": True,
    }


def self_test():
    """Deterministic offline logic smoke test: no FM24 process required."""
    # A fixture-like graph block with score fields at non-adjacent offsets.
    scores = [(0, 0), (1, 0), (1, 1), (2, 1), (1, 1)]
    rows = []
    for home, away in scores:
        block = bytearray(256)
        block[0x40] = home
        block[0xA0] = away
        rows.append({
            "score": (home, away),
            "_blocks": {"session_0_ptr_0x28_ptr_0x18": bytes(block)},
        })
    home = individual_score_candidates(rows, 0, 0, 0)
    away = individual_score_candidates(rows, 1, 0, 0)
    assert any(v["offset"] == "0x40" for v in home)
    assert any(v["offset"] == "0xa0" for v in away)
    report = score_transition_report(rows)
    assert report[-1]["reversal"] is True
    assert cross_side_validation(rows, 0, home)["strength"] == (
        "multi_change_with_negative_controls"
    )
    print("Probe 10 self-test OK: separated fields, negative controls, reversal.")



def main():
    parser = argparse.ArgumentParser(description="FMODD Score Probe 10 (só leitura)")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--self-test", action="store_true", help="Run offline algorithm checks and exit")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if sys.platform != "win32":
        parser.error("Requer Windows.")
    print("FMODD LIVE SCORE PROBE 10 | leitura apenas | sem alteração ao FM24")
    print("Precisamos de pelo menos dois marcadores diferentes da MESMA partida.")
    print("Ex.: regista 0-0; deixa o jogo correr; após um golo PAUSA e regista 1-0.")
    print("Enquanto não houver mudança de marcador, não podemos confirmar nenhum offset.")
    checkpoints = []
    with open_supported_reader() as (_path, layout, module, reader):
        if layout.key != "fm24":
            raise RuntimeError("Este diagnóstico requer FM24.")
        base = module.base_address
        # The validated GAME_MATCH_SESSION vector is authoritative here.
        # Some FM24 views report an inactive generic state even while the
        # actual match session is present. Never scan if validation fails.
        sessions = native_sessions(reader, layout, base)
        if not sessions:
            raise RuntimeError(
                "Não foi encontrada nenhuma GAME_MATCH_SESSION ativa. "
                "Abre o relvado da partida e deixa o cronómetro visível."
            )
        print(f"Sessão nativa validada: {len(sessions)}", flush=True)
        regions = list(iter_readable_regions(reader.process))
        for index in range(1, MAX_CHECKPOINTS + 1):
            score = score_prompt(index)
            if score is None:
                break
            blocks, stats = capture(reader, layout, base, regions)
            if not blocks:
                print("Sem blocos legíveis; tenta novamente.")
                continue
            # Re-sample while the match viewer is paused to detect object
            # churn; only blocks identical across both reads can be compared.
            time.sleep(0.25)
            blocks_again, second_stats = capture(reader, layout, base, regions)
            stable = {key: blob for key, blob in blocks.items()
                      if blocks_again.get(key) == blob}
            session_blob = stable.get("session_0")
            minute_raw = (
                struct.unpack_from("<I", session_blob, 0xE8)[0]
                if session_blob is not None and len(session_blob) >= 0xEC
                else None
            )
            # Probe 8 observed 0xD0A70000+ values at this offset: never
            # mislabel those unexplained bitfields as a genuine minute.
            stats["clock_field_raw_hex"] = (
                hex(minute_raw) if minute_raw is not None else None
            )
            stats["verified_minute_candidate"] = (
                minute_raw if minute_raw is not None and minute_raw <= 150 else None
            )
            stats["stable_blocks"] = len(stable)
            stats["unstable_blocks"] = len(blocks) - len(stable)
            stats["second_read_failures"] = second_stats["read_failures"]
            checkpoints.append({"score": score, "stats": stats, "_blocks": stable})
            print(f"  Registado {score[0]}-{score[1]} | "
                  f"{len(stable)} blocos estáveis | "
                  f"leituras falhadas: {stats['read_failures']}", flush=True)
            print("  Para outro checkpoint, retoma FM24. "
                  "Quando o marcador mudar, PAUSA e volta aqui. "
                  "ENTER vazio termina.\n", flush=True)
    candidates, warning = find_pair_candidates(checkpoints) if checkpoints else (
        [], "Nenhum checkpoint registado.")
    individual_home = individual_score_candidates(
        checkpoints, 0, base, layout.fixture_result_vtable_rva
    ) if checkpoints else []
    individual_away = individual_score_candidates(
        checkpoints, 1, base, layout.fixture_result_vtable_rva
    ) if checkpoints else []
    known_structures = known_result_structures(
        checkpoints, base, layout.fixture_result_vtable_rva, layout
    ) if checkpoints else []
    all_scores = [item["score"] for item in checkpoints]
    doc = {
        "schema_version": 10,
        "type": "fmodd_live_native_score_structural_checkpoint_correlations",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "checkpoints": [
            {"score": {"home": item["score"][0], "away": item["score"][1]},
             "memory_stats": item["stats"]} for item in checkpoints
        ],
        "distinct_scorelines": len(set(map(tuple, all_scores))),
        "candidates": candidates,
        "score_transitions": score_transition_report(checkpoints),
        "home_evidence": cross_side_validation(checkpoints, 0, individual_home),
        "away_evidence": cross_side_validation(checkpoints, 1, individual_away),
        "capture_strategy": "bounded_two_level_match_session_pointer_graph",
        "home_field_candidates": individual_home,
        "away_field_candidates": individual_away,
        "known_fixture_result_structures": known_structures,
        "known_result_offsets": {
            "home": hex(layout.result_home_goals_offset),
            "away": hex(layout.result_away_goals_offset),
            "vtable": hex(layout.fixture_result_vtable_rva),
        },
        "warning": warning,
        "note": "Candidatos não confirmam o marcador real. "
                "Confirmar em outra partida com alterações dos dois lados. "
                "As estruturas de resultados concluídos podem não estar disponíveis em jogo. "
                "Sem dados brutos, endereços, nomes, IDs de equipa ou ficheiros save. "
                "É necessária confirmação em outra partida com golos de ambos os lados.",
    }
    out = args.out or (
        Path(os.environ.get("USERPROFILE") or Path.home()) /
        "Documents" / "FMODD-Live-Diagnostics" /
        f"live_score_probe_v10_{datetime.now():%Y%m%d_%H%M%S}.json"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nCandidatos: {len(candidates)} | Relatório: {out}")
    if warning:
        print(warning)
    print("Envia-me o JSON para avaliarmos as correlações.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nCancelado.")
        raise SystemExit(130)
    except Exception as exc:
        import traceback
        print(f"\nErro no diagnóstico: {exc}", flush=True)
        traceback.print_exc()
        try:
            input("\nPressiona ENTER para fechar e envia-me o erro acima: ")
        except (EOFError, KeyboardInterrupt):
            pass
        raise SystemExit(1)
