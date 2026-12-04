"""FMODD Live Probe 5: targeted numeric traces of FM24 match-session candidates.

Reuses confirmed FM24 session vector and V4's discoveries. Observes only
known candidate numeric fields in a validated active session and the object
pointed to by session+0x68. Never stores arbitrary raw memory or addresses.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import struct
import sys
import time
from datetime import datetime
from pathlib import Path

from fm_collector.win32 import read_process_memory
from tools.preview_cup_odds import (
    decode_vector_header, open_supported_reader, read_match_engine_state_from_reader,
)

# (target label, pointer slot or None, field offset)
FIELDS = [
    ("session", None, 0xB8),
    ("session", None, 0xBC),
    ("session", None, 0xC0),
    ("session", None, 0xE8),
    ("ptr68", 0x68, 0x68),
    ("ptr68", 0x68, 0x6C),
    ("ptr68", 0x68, 0x74),
    ("ptr68", 0x68, 0x78),
    ("ptr68", 0x68, 0x7C),
    ("ptr28", 0x28, 0x94),
    ("ptr30", 0x30, 0x8C),
]
MAX_READ = 8


def first_active_session(reader, layout, base):
    a, b, vtable = (
        layout.match_session_pointer_rva,
        layout.match_session_vtable_rva,
        getattr(layout, "game_match_session_vtable_rva", None),
    )
    if None in (a, b, vtable):
        raise RuntimeError("Layout da sessão nativa FM24 indisponível.")
    manager = reader.ptr(base + a)
    if not manager or reader.ptr(manager) != base + b:
        raise RuntimeError("Gestor de partidas FM24 não validado.")
    vector = reader.bytes(manager + 8, 24)
    header = decode_vector_header(vector, 8, 4096, 4096, allow_null_empty=True) if vector else None
    if header is None or header[3] < 1:
        raise RuntimeError("É necessário estar dentro de uma partida do FM24.")
    slots = reader.bytes(header[0], min(header[3], 8) * 8)
    if not slots:
        raise RuntimeError("Não foi possível ler o vetor de sessões.")
    for (address,) in struct.iter_unpack("<Q", slots):
        if address and reader.ptr(address) == base + vtable:
            return address
    raise RuntimeError("Nenhuma sessão nativa validada.")


def target_addresses(reader, session):
    result = {"session": session}
    for name, ptr in (("ptr68", 0x68), ("ptr28", 0x28), ("ptr30", 0x30)):
        raw = read_process_memory(reader.process, session + ptr, 8)
        if raw and len(raw) == 8:
            candidate = struct.unpack("<Q", raw)[0]
            if 0x10000 < candidate < 0x7FFFFFFFFFFF:
                probe = read_process_memory(reader.process, candidate, MAX_READ)
                if probe and len(probe) == MAX_READ:
                    result[name] = candidate
    return result


def numeric(raw):
    """Report only plausible low-range decoded numbers, not raw bit patterns."""
    if raw is None or len(raw) != MAX_READ:
        return None
    u32 = struct.unpack_from("<I", raw)[0]
    u16 = struct.unpack_from("<H", raw)[0]
    f32 = struct.unpack_from("<f", raw)[0]
    f64 = struct.unpack_from("<d", raw)[0]
    result = {}
    if 0 <= u16 <= 20000:
        result["u16"] = u16
    if 0 <= u32 <= 10000000:
        result["u32"] = u32
    if math.isfinite(f32) and 0 <= f32 <= 100000:
        result["f32"] = round(f32, 5)
    if math.isfinite(f64) and 0 <= f64 <= 100000:
        result["f64"] = round(f64, 5)
    return result or None


def sample(reader, targets, phase, seconds, interval):
    points = []
    failed = 0
    ticks = max(2, int(seconds / interval) + 1)
    for tick in range(ticks):
        if tick:
            time.sleep(interval)
        values = {}
        for name, _, offset in FIELDS:
            address = targets.get(name)
            if not address:
                continue
            raw = read_process_memory(reader.process, address + offset, MAX_READ)
            if raw is None or len(raw) != MAX_READ:
                failed += 1
                continue
            val = numeric(raw)
            if val:
                values[f"{name}+{offset:#x}"] = val
        points.append({"elapsed_seconds": round(tick * interval, 2), "values": values})
    print(f"  {phase}: {ticks} amostras, {failed} leituras falhadas.", flush=True)
    return {"phase": phase, "samples": ticks, "read_failures": failed, "points": points}


def changes_summary(phases):
    results = {}
    for phase in phases:
        changes = {}
        previous = {}
        for point in phase["points"]:
            for name, value in point["values"].items():
                if name in previous and previous[name] != value:
                    changes[name] = changes.get(name, 0) + 1
                previous[name] = value
        results[phase["phase"]] = changes
    return results


def main():
    parser = argparse.ArgumentParser(description="FMODD Live Probe 5 — verificar valores numéricos de minuto/estado FM24")
    parser.add_argument("--phase-seconds", type=float, default=15)
    parser.add_argument("--interval", type=float, default=0.5)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Esta ferramenta requer Windows.")
    if not 5 <= args.phase_seconds <= 45 or not 0.25 <= args.interval <= 3:
        parser.error("Fases de 5 a 45s; intervalo de 0,25 a 3s.")
    print("FMODD LIVE PROBE 5 — números candidatos de sessão FM24, SÓ LEITURA")
    print("O teste NÃO altera o jogo, nem garante que os campos representam minutos.")
    with open_supported_reader() as (_path, layout, module, reader):
        if layout.key != "fm24":
            raise RuntimeError("O FM24 não está selecionado.")
        state = read_match_engine_state_from_reader(reader, layout, module.base_address)
        if not state.get("active"):
            raise RuntimeError("Entra no ecrã de uma partida FM24 antes de iniciar.")
        session = first_active_session(reader, layout, module.base_address)
        targets = target_addresses(reader, session)
        print("Blocos reconhecidos:", ", ".join(sorted(targets)))
        input("\n1/3 PAUSA o FM24 e pressiona ENTER para começar 15s pausado.")
        first = sample(reader, targets, "pausa_inicial", args.phase_seconds, args.interval)
        start_minute = input("Minuto aproximado mostrado no FM24 agora (ex.: 24, 45+1; opcional): ").strip()[:15]
        input("\n2/3 ENTER e volta ao FM24: RETOMA a partida dentro de 5 segundos.")
        print("A observação começa em 5 segundos...", flush=True)
        time.sleep(5)
        playing = sample(reader, targets, "jogo_a_decorrer", args.phase_seconds, args.interval)
        input("\n3/3 PAUSA o FM24 e pressiona ENTER para a observação final.")
        end_minute = input("Minuto aproximado mostrado no FM24 agora (ex.: 39; opcional): ").strip()[:15]
        final = sample(reader, targets, "pausa_final", args.phase_seconds, args.interval)
    phases = [first, playing, final]
    result = {
        "schema_version": 5,
        "type": "fmodd_live_session_numeric_candidates",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "phase_seconds": args.phase_seconds,
        "interval_seconds": args.interval,
        "known_targets": list(targets),
        "visual_clock_notes": {"before_play": start_minute, "after_play": end_minute},
        "phase_change_counts": changes_summary(phases),
        "phases": phases,
        "note": "Os números não representam minutos/golos até serem validados. Não contém endereços absolutos nem memória bruta.",
    }
    out = args.out or (Path(os.environ.get("USERPROFILE") or Path.home()) /
        "Documents" / "FMODD-Live-Diagnostics" / f"live_probe_v5_{datetime.now():%Y%m%d_%H%M%S}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nRelatório: {out}")
    print("Envia-me o JSON para comparar os valores ao minuto visual do jogo.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nCancelado.")
        raise SystemExit(130)
    except Exception as exc:
        print(f"\nDiagnóstico interrompido: {exc}")
        raise SystemExit(1)
