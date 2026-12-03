"""FMODD Live Probe 2: bounded read-only pointer-target change analysis.

Observe a validated FM24 match-session manager and a small set of its
first-level pointer targets during three operator-controlled phases.
Only byte change counts and offsets are retained; NEVER raw FM24 memory
or account/save data. No process writes or game hooks.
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

from fm_collector.win32 import iter_readable_regions, open_process, read_process_memory
from tools.initial_data_audit import select_process_layout
from tools.capture_match_session import (
    FM24_MATCH_SESSION_POINTER_RVA,
    FM24_MATCH_SESSION_VTABLE_RVA,
)

SESSION_SCAN_BYTES = 16 * 1024
TARGET_BYTES = 256
MAX_POINTER_TARGETS = 96
SAMPLE_INTERVAL = 1.0
PHASE_SECONDS = 12

def find_readable_region(regions, address: int, length: int):
    for region in regions:
        if region.base_address <= address and address + length <= region.base_address + region.size:
            return region
    return None

def discover_targets(process, session: int, regions, *, max_targets=MAX_POINTER_TARGETS):
    session_data = read_process_memory(process, session, SESSION_SCAN_BYTES)
    if not session_data or len(session_data) != SESSION_SCAN_BYTES:
        raise RuntimeError("Não foi possível ler a estrutura da sessão FM24.")
    targets = [("session", session, SESSION_SCAN_BYTES, None)]
    seen = {session}
    for off in range(8, SESSION_SCAN_BYTES - 7, 8):
        ptr = struct.unpack_from("<Q", session_data, off)[0]
        if ptr in seen or ptr < 0x10000 or ptr > 0x7FFFFFFFFFFF:
            continue
        if not find_readable_region(regions, ptr, TARGET_BYTES):
            continue
        targets.append((f"slot_0x{off:x}", ptr, TARGET_BYTES, off))
        seen.add(ptr)
        if len(targets) >= max_targets + 1:
            break
    return targets

def diff_offsets(before: bytes, after: bytes):
    return [i for i, (a, b) in enumerate(zip(before, after)) if a != b]

def sample_phase(process, targets, name: str, duration: float, interval: float):
    print(f"  A observar {name} durante {duration:g}s ({len(targets)} estruturas)...", flush=True)
    records = {label: [] for label, *_ in targets}
    steps = max(2, int(duration / interval) + 1)
    for step in range(steps):
        if step:
            time.sleep(interval)
        for label, address, length, _ in targets:
            chunk = read_process_memory(process, address, length)
            records[label].append(chunk if chunk and len(chunk) == length else None)
        if step % max(1, steps // 4) == 0:
            print(f"  {step + 1}/{steps}", flush=True)
    return records

def summarize(samples):
    changed_by_target = {}
    valid_pairs = 0
    for target, seq in samples.items():
        counts = {}
        pairs = 0
        for prev, current in zip(seq, seq[1:]):
            if prev is None or current is None:
                continue
            pairs += 1
            for offset in diff_offsets(prev, current):
                counts[offset] = counts.get(offset, 0) + 1
        changed_by_target[target] = counts
        valid_pairs += pairs
    return changed_by_target, valid_pairs

def rank_changes(paused_a, running, paused_b, targets):
    left, _ = summarize(paused_a)
    active, _ = summarize(running)
    right, _ = summarize(paused_b)
    scored = []
    for label, _addr, size, source in targets:
        active_events = sum(active[label].values())
        pause_events = sum(left[label].values()) + sum(right[label].values())
        if active_events == 0 and pause_events == 0:
            continue
        top = sorted(active[label].items(), key=lambda x: (-x[1], x[0]))[:12]
        scored.append({
            "target": label,
            "source_pointer_offset": hex(source) if source is not None else None,
            "bytes_examined": size,
            "running_change_events": active_events,
            "pause_change_events": pause_events,
            "running_unique_offsets": len(active[label]),
            "pause_unique_offsets": len(set(left[label]) | set(right[label])),
            "candidate_score": active_events - 2 * pause_events,
            "top_running_offsets": [
                {"offset": hex(off), "changed_between_samples": count} for off, count in top
            ],
        })
    return sorted(scored, key=lambda x: (-x["candidate_score"], -x["running_change_events"]))[:50]

def main() -> int:
    parser = argparse.ArgumentParser(description="FM24 Live Probe 2 — investigação de memória só de leitura")
    parser.add_argument("--phase-seconds", type=float, default=PHASE_SECONDS)
    parser.add_argument("--interval", type=float, default=SAMPLE_INTERVAL)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    if not 4 <= args.phase_seconds <= 60 or not 0.25 <= args.interval <= 5:
        parser.error("Duração entre 4–60 segundos; intervalo entre 0,25–5 segundos.")
    if sys.platform != "win32":
        parser.error("A ferramenta requer Windows com FM24 em execução.")
    print("FMODD LIVE PROBE 2 — APENAS LEITURA", flush=True)
    print("Observa pequenos blocos de memória, sem alterar o jogo, saldo ou saves.", flush=True)
    pid, _path, layout = select_process_layout()
    if layout.key != "fm24":
        raise RuntimeError("É necessário um FM24 com estrutura reconhecida.")
    with open_process(pid) as process:
        module = layout.module(process)
        if not module:
            raise RuntimeError("O módulo do FM24 não foi identificado.")
        root_bytes = read_process_memory(
            process, module.base_address + FM24_MATCH_SESSION_POINTER_RVA, 8,
        )
        if not root_bytes:
            raise RuntimeError("Não foi possível encontrar a sessão.")
        session = struct.unpack("<Q", root_bytes)[0]
        vt_bytes = read_process_memory(process, session, 8)
        if not vt_bytes or struct.unpack("<Q", vt_bytes)[0] != module.base_address + FM24_MATCH_SESSION_VTABLE_RVA:
            raise RuntimeError("O objeto encontrado não corresponde ao gestor de sessão esperado.")
        regions = list(iter_readable_regions(process))
        targets = discover_targets(process, session, regions)
        print(f"Gestor encontrado. {len(targets) - 1} referências legíveis a observar.", flush=True)
        input("\n1/3: PAUSA o FM24 durante o intervalo ou durante o jogo. Pressiona ENTER aqui.")
        paused_a = sample_phase(process, targets, "jogo pausado (base)", args.phase_seconds, args.interval)
        input("\n2/3: Prepara-te para INICIAR/RETOMAR a partida. Pressiona ENTER e volta imediatamente ao FM24.")
        print("  Tens 5 segundos para voltar ao FM24 e retomar o jogo...", flush=True)
        time.sleep(5)
        running = sample_phase(process, targets, "jogo a decorrer", args.phase_seconds, args.interval)
        input("\n3/3: PAUSA novamente o FM24 e só depois pressiona ENTER aqui.")
        paused_b = sample_phase(process, targets, "jogo novamente pausado", args.phase_seconds, args.interval)
    ranked = rank_changes(paused_a, running, paused_b, targets)
    result = {
        "schema_version": 2,
        "type": "fmodd_live_pointer_target_deltas",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "phase_seconds": args.phase_seconds,
        "interval_seconds": args.interval,
        "first_level_pointer_targets": len(targets) - 1,
        "target_bytes": TARGET_BYTES,
        "session_bytes": SESSION_SCAN_BYTES,
        "notice": "Nenhum byte bruto ou endereço absoluto da memória FM24 foi guardado. Scores são hipóteses, não minuto/resultado identificados.",
        "candidates": ranked,
    }
    out = args.out or (
        Path(os.environ.get("USERPROFILE") or Path.home()) / "Documents"
        / "FMODD-Live-Diagnostics" / f"live_probe_v2_{datetime.now():%Y%m%d_%H%M%S}.json"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nObservação concluída. {len(ranked)} candidatos com alterações.")
    for candidate in ranked[:8]:
        print(f"  {candidate['target']}: ativo={candidate['running_change_events']}, "
              f"pausa={candidate['pause_change_events']}, score={candidate['candidate_score']}")
    print("\nEnvia-me este JSON:", out)
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nCancelado.")
        raise SystemExit(130)
    except Exception as exc:
        print(f"\nErro: {exc}")
        raise SystemExit(1)
