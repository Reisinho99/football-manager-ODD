"""FM24 Live Probe 4: observe bounded first-level references of real match sessions.

Builds on the FMODD native session-vector detector. Identifies pointer targets
from validated GAME_MATCH_SESSION objects; compares them in pause/play/pause.
Raw memory, addresses, names and player/save data are not persisted.
Reads only. Research candidate offsets are not proven match time or score.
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

from fm_collector.win32 import iter_readable_regions, read_process_memory
from tools.preview_cup_odds import (
    decode_vector_header, open_supported_reader, read_match_engine_state_from_reader,
)

SESSION_BYTES = 4096
TARGET_BYTES = 256
MAX_TARGETS = 96
MAX_SESSIONS = 4


def containing_region(regions, address, size):
    return next((
        reg for reg in regions
        if reg.base_address <= address
        and address + size <= reg.base_address + reg.size
    ), None)


def active_sessions(reader, layout, base):
    manager_rva = layout.match_session_pointer_rva
    manager_vtable_rva = layout.match_session_vtable_rva
    session_vtable_rva = getattr(layout, "game_match_session_vtable_rva", None)
    if None in (manager_rva, manager_vtable_rva, session_vtable_rva):
        raise RuntimeError("Layout de sessões FM24 incompleto.")
    manager = reader.ptr(base + manager_rva)
    if not manager or reader.ptr(manager) != base + manager_vtable_rva:
        raise RuntimeError("Gestor de sessões FM24 não identificado.")
    raw = reader.bytes(manager + 8, 24)
    header = decode_vector_header(raw, 8, 4096, 4096, allow_null_empty=True) if raw else None
    if header is None:
        raise RuntimeError("Vetor de sessões FM24 inválido.")
    if not header[3]:
        return []
    count = min(header[3], MAX_SESSIONS)
    slots = reader.bytes(header[0], count * 8)
    if not slots or len(slots) != count * 8:
        raise RuntimeError("Não foi possível ler o vetor de sessões.")
    return [
        address for (address,) in struct.iter_unpack("<Q", slots)
        if address and reader.ptr(address) == base + session_vtable_rva
    ]


def discover_targets(reader, sessions, regions):
    """Only direct pointer slots of the validated session, with bounded reads."""
    targets = {}
    stats = {"session_candidates": len(sessions), "session_reads_failed": 0,
             "pointer_slots_examined": 0, "pointer_targets_unreadable": 0}
    seen = set(sessions)
    for index, address in enumerate(sessions):
        raw = read_process_memory(reader.process, address, SESSION_BYTES)
        if raw is None or len(raw) != SESSION_BYTES:
            stats["session_reads_failed"] += 1
            continue
        targets[f"session_{index}"] = (address, SESSION_BYTES)
        for offset in range(8, SESSION_BYTES - 7, 8):
            stats["pointer_slots_examined"] += 1
            pointer = struct.unpack_from("<Q", raw, offset)[0]
            if pointer in seen or pointer < 0x10000 or pointer > 0x7FFFFFFFFFFF:
                continue
            if containing_region(regions, pointer, TARGET_BYTES) is None:
                stats["pointer_targets_unreadable"] += 1
                continue
            seen.add(pointer)
            targets[f"session_{index}_ptr_{offset:#x}"] = (pointer, TARGET_BYTES)
            if len(targets) >= MAX_TARGETS + len(sessions):
                return targets, stats
    return targets, stats


def sample_phase(reader, targets, label, seconds, interval):
    ticks = max(2, int(seconds / interval) + 1)
    observations = {key: [] for key in targets}
    for tick in range(ticks):
        if tick:
            time.sleep(interval)
        for key, (address, size) in targets.items():
            raw = read_process_memory(reader.process, address, size)
            observations[key].append(raw if raw is not None and len(raw) == size else None)
        if tick in (0, ticks - 1):
            print(f"  {label}: {tick + 1}/{ticks} amostras", flush=True)
    offsets = {}
    failed_reads = 0
    valid_pairs = 0
    for key, chunks in observations.items():
        failures = sum(chunk is None for chunk in chunks)
        failed_reads += failures
        changes = {}
        pairs = 0
        for before, after in zip(chunks, chunks[1:]):
            if before is None or after is None:
                continue
            pairs += 1
            valid_pairs += 1
            for index, (old, new) in enumerate(zip(before, after)):
                if old != new:
                    changes[index] = changes.get(index, 0) + 1
        offsets[key] = changes
    return {
        "phase": label, "samples": ticks, "failed_reads": failed_reads,
        "valid_read_pairs": valid_pairs, "changes": offsets,
    }


def rank(phase_a, phase_b, phase_c):
    result = []
    for key, active in phase_b["changes"].items():
        before = phase_a["changes"].get(key, {})
        after = phase_c["changes"].get(key, {})
        for offset in set(active) | set(before) | set(after):
            running = active.get(offset, 0)
            paused = before.get(offset, 0) + after.get(offset, 0)
            if running == 0 and paused == 0:
                continue
            result.append({
                "target": key, "offset": hex(offset),
                "running_change_events": running,
                "paused_change_events": paused,
                "candidate_score": running - 2 * paused,
            })
    return sorted(result, key=lambda x: (
        -x["candidate_score"], -x["running_change_events"],
        x["target"], x["offset"],
    ))[:120]


def main():
    parser = argparse.ArgumentParser(description="FMODD Live Probe 4: referências das sessões nativas FM24")
    parser.add_argument("--phase-seconds", type=float, default=15)
    parser.add_argument("--interval", type=float, default=0.5)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Só funciona no Windows.")
    if not 5 <= args.phase_seconds <= 45 or not 0.25 <= args.interval <= 3:
        parser.error("Fases de 5–45 s; intervalos de 0,25–3 s.")
    print("FMODD LIVE PROBE 4 | sessões ativas e suas referências | APENAS LEITURA")
    print("Nenhuma memória bruta, dados pessoais ou alterações de jogo serão gravados.")
    with open_supported_reader() as (_path, layout, module, reader):
        if layout.key != "fm24":
            raise RuntimeError("É necessário um FM24 com layout reconhecido.")
        engine = read_match_engine_state_from_reader(reader, layout, module.base_address)
        sessions = active_sessions(reader, layout, module.base_address)
        if not engine.get("active") or not sessions:
            raise RuntimeError("Abre o ecrã de uma partida ativa do FM24 e tenta novamente.")
        regions = list(iter_readable_regions(reader.process))
        targets, discovery = discover_targets(reader, sessions, regions)
        print(f"Sessões validadas: {len(sessions)} | Blocos observados: {len(targets)}", flush=True)
        if not targets:
            raise RuntimeError("As sessões não têm blocos legíveis.")
        input("\n1/3: PAUSA o FM24 e pressiona ENTER para o registo de base.")
        paused_a = sample_phase(reader, targets, "pausa_inicial", args.phase_seconds, args.interval)
        input("\n2/3: Pressiona ENTER, volta ao FM24 e RETOMA o jogo nos 5 segundos seguintes.")
        print("  Observação do jogo ativo começa dentro de 5 segundos...", flush=True)
        time.sleep(5)
        active = sample_phase(reader, targets, "jogo_a_decorrer", args.phase_seconds, args.interval)
        input("\n3/3: PAUSA novamente o FM24, depois pressiona ENTER.")
        paused_b = sample_phase(reader, targets, "pausa_final", args.phase_seconds, args.interval)
    candidates = rank(paused_a, active, paused_b)
    output = {
        "schema_version": 4,
        "type": "fmodd_live_native_session_pointer_deltas",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "phase_seconds": args.phase_seconds,
        "interval_seconds": args.interval,
        "validated_sessions_at_start": len(sessions),
        "tracked_memory_blocks": len(targets),
        "discovery": discovery,
        "phases": [{
            key: value for key, value in phase.items() if key != "changes"
        } for phase in (paused_a, active, paused_b)],
        "candidates": candidates,
        "note": "Candidatos são diferenças de offsets, NÃO minutos/golos validados. Ponteiros são recolhidos apenas no início; resultados nulos podem indicar mudança de objetos.",
    }
    out = args.out or (Path(os.environ.get("USERPROFILE") or Path.home()) /
        "Documents" / "FMODD-Live-Diagnostics" / f"live_probe_v4_{datetime.now():%Y%m%d_%H%M%S}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nCandidatos observados: {len(candidates)}")
    print("Leituras falhadas durante o jogo:", active["failed_reads"])
    print("Relatório:", out)
    print("Envia-me o JSON e os minutos aproximados observados durante as três fases.")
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
