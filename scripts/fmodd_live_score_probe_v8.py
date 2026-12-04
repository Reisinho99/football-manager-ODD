"""FM24 Score Probe 8 — correlate paused scoreboard checkpoints with native memory.

Research-only, no writes. The user manually records known scorelines while the
FM24 match viewer is paused. The tool samples bounded session and one-level
pointer targets and searches for pairs of small integers that agree across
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
MAX_TARGETS = 100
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


def capture(reader, layout, base, regions):
    """Use stable relative slot IDs, not volatile absolute addresses."""
    sessions = native_sessions(reader, layout, base)
    blocks = {}
    stats = {"validated_sessions": len(sessions), "read_failures": 0,
             "pointer_slots_examined": 0, "pointer_targets_unreadable": 0}
    seen = set(sessions)
    for index, address in enumerate(sessions):
        raw = read_process_memory(reader.process, address, SESSION_BYTES)
        if raw is None or len(raw) != SESSION_BYTES:
            stats["read_failures"] += 1
            continue
        blocks[f"session_{index}"] = raw
        for offset in range(8, SESSION_BYTES - 7, 8):
            stats["pointer_slots_examined"] += 1
            pointer = struct.unpack_from("<Q", raw, offset)[0]
            if pointer in seen or pointer < 0x10000 or pointer > 0x7FFFFFFFFFFF:
                continue
            if not readable_region(regions, pointer, TARGET_BYTES):
                stats["pointer_targets_unreadable"] += 1
                continue
            seen.add(pointer)
            target = read_process_memory(reader.process, pointer, TARGET_BYTES)
            if target is None or len(target) != TARGET_BYTES:
                stats["read_failures"] += 1
                continue
            blocks[f"session_{index}_ptr_{offset:#x}"] = target
            if len(blocks) >= MAX_TARGETS + len(sessions):
                break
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


def main():
    parser = argparse.ArgumentParser(description="FMODD Score Probe 8 (só leitura)")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Requer Windows.")
    print("FMODD LIVE SCORE PROBE 8 | leitura apenas | sem alteração ao FM24")
    print("Precisamos de pelo menos dois marcadores diferentes da MESMA partida.")
    print("Ex.: regista 0-0; deixa o jogo correr; após um golo PAUSA e regista 1-0.")
    print("Enquanto não houver mudança de marcador, não podemos confirmar nenhum offset.")
    checkpoints = []
    with open_supported_reader() as (_path, layout, module, reader):
        if layout.key != "fm24":
            raise RuntimeError("Este diagnóstico requer FM24.")
        base = module.base_address
        engine = read_match_engine_state_from_reader(reader, layout, base)
        if not engine.get("active"):
            raise RuntimeError("Entra primeiro no ecrã de uma partida.")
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
            stats["native_match_minute"] = (
                struct.unpack_from("<I", session_blob, 0xE8)[0]
                if session_blob is not None and len(session_blob) >= 0xEC
                else None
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
    all_scores = [item["score"] for item in checkpoints]
    doc = {
        "schema_version": 8,
        "type": "fmodd_live_native_score_checkpoint_correlations",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "checkpoints": [
            {"score": {"home": item["score"][0], "away": item["score"][1]},
             "memory_stats": item["stats"]} for item in checkpoints
        ],
        "distinct_scorelines": len(set(map(tuple, all_scores))),
        "candidates": candidates,
        "warning": warning,
        "note": "Candidatos não confirmam o marcador real. "
                "Sem dados brutos, endereços, nomes, IDs de equipa ou ficheiros save. "
                "É necessária confirmação em outra partida com golos de ambos os lados.",
    }
    out = args.out or (
        Path(os.environ.get("USERPROFILE") or Path.home()) /
        "Documents" / "FMODD-Live-Diagnostics" /
        f"live_score_probe_v8_{datetime.now():%Y%m%d_%H%M%S}.json"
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
        print(f"\nErro no diagnóstico: {exc}")
        raise SystemExit(1)
