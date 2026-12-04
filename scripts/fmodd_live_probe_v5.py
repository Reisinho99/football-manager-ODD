"""FM24 Live Probe 5: trace numerical values at offsets identified by Probe 4.

Read-only. Samples validated live match sessions and a single associated
pointer at session+0x68. Reports small selected numerical fields, not memory
dumps, arbitrary pointers, match identities, saves, or account information.
No inference of minute or score is made without external validation.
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

# Probe 4: specific stable-when-paused candidate byte neighborhoods.
FIELDS = {
    "session": (0xB8, 0xC0, 0xE8),
    "associated_0x68": (0x68, 0x74, 0x78),
}
READ_SIZES = {"session": 0xF0, "associated_0x68": 0x88}


def session_address(reader, layout, base):
    pointer = layout.match_session_pointer_rva
    vtable = layout.match_session_vtable_rva
    game_vtable = getattr(layout, "game_match_session_vtable_rva", None)
    if None in (pointer, vtable, game_vtable):
        raise RuntimeError("Layout de sessões FM24 não disponível.")
    manager = reader.ptr(base + pointer)
    if not manager or reader.ptr(manager) != base + vtable:
        raise RuntimeError("Gestor de sessões FM24 não encontrado.")
    raw = reader.bytes(manager + 8, 24)
    header = decode_vector_header(raw, 8, 4096, 4096, allow_null_empty=True) if raw else None
    if header is None or header[3] < 1:
        raise RuntimeError("Não existe uma sessão ativa validada.")
    slots = reader.bytes(header[0], min(header[3], 8) * 8)
    if not slots:
        raise RuntimeError("Não foi possível ler o vetor de sessões.")
    for (address,) in struct.iter_unpack("<Q", slots):
        if address and reader.ptr(address) == base + game_vtable:
            return address
    raise RuntimeError("Não foi identificada uma GAME_MATCH_SESSION válida.")


def number_views(raw, offset):
    """Interpret only the bounded field; never expose opaque pointer values."""
    values = {}
    if not raw or len(raw) < offset + 8:
        return None
    for fmt, name in (("<I", "u32"), ("<i", "i32"), ("<f", "f32"),
                      ("<Q", "u64"), ("<d", "f64")):
        val = struct.unpack_from(fmt, raw, offset)[0]
        if isinstance(val, float):
            if not math.isfinite(val):
                continue
            val = round(val, 6)
        # 64-bit values may be memory addresses. Suppress values in a canonical
        # userspace pointer range and avoid writing full 64-bit opaque integers.
        if name == "u64":
            if 0x10000 <= val <= 0x7FFFFFFFFFFF:
                continue
            if val > 0xFFFFFFFF:
                continue
        if name == "f64" and abs(val) > 1e12:
            continue
        values[name] = val
    return values


def capture(reader, layout, base):
    session = session_address(reader, layout, base)
    header = read_process_memory(reader.process, session, READ_SIZES["session"])
    if header is None or len(header) != READ_SIZES["session"]:
        return None, "session_read_failed"
    target = struct.unpack_from("<Q", header, 0x68)[0]
    associated = None
    if target >= 0x10000 and target <= 0x7FFFFFFFFFFF:
        associated = read_process_memory(reader.process, target, READ_SIZES["associated_0x68"])
        if associated is None or len(associated) != READ_SIZES["associated_0x68"]:
            associated = None
    snapshot = {}
    for kind, raw in (("session", header), ("associated_0x68", associated)):
        for off in FIELDS[kind]:
            snapshot[f"{kind}+{off:#x}"] = number_views(raw, off)
    return snapshot, None


def prompt_minute(message):
    value = input(message).strip()
    if not value:
        return None
    try:
        if "+" in value:
            main, extra = value.split("+", 1)
            if 0 <= int(main) <= 130 and 0 <= int(extra) <= 30:
                return {"minute": int(main), "added": int(extra)}
        if 0 <= int(value) <= 130:
            return {"minute": int(value), "added": 0}
    except ValueError:
        pass
    print("Minuto não reconhecido. Será registado como desconhecido.")
    return None


def phase(reader, layout, base, label, seconds, interval):
    samples = []
    failures = {}
    count = max(2, int(seconds / interval) + 1)
    start = time.monotonic()
    for i in range(count):
        if i:
            target = start + i * interval
            time.sleep(max(0, target - time.monotonic()))
        row, error = capture(reader, layout, base)
        if error:
            failures[error] = failures.get(error, 0) + 1
        samples.append({"elapsed_seconds": round(time.monotonic() - start, 3), "values": row})
        if i in (0, count - 1):
            print(f"  {label}: {i+1}/{count}", flush=True)
    return {"phase": label, "samples": samples, "failures": failures}


def compact(phases):
    """Keep only transitions and endpoint values, not repetitive observations."""
    output = []
    for phase_data in phases:
        previous = {}
        transitions = []
        readable = 0
        for item in phase_data["samples"]:
            current = item["values"]
            if current is None:
                continue
            readable += 1
            changed = {}
            for key, views in current.items():
                if views != previous.get(key) or not previous:
                    changed[key] = views
            if changed:
                transitions.append({"at_seconds": item["elapsed_seconds"], "fields": changed})
            previous = current
        output.append({
            "phase": phase_data["phase"], "sample_count": len(phase_data["samples"]),
            "readable_samples": readable, "failures": phase_data["failures"],
            "transitions": transitions[:180],
            "transitions_truncated": max(0, len(transitions) - 180),
        })
    return output


def main():
    parser = argparse.ArgumentParser(description="FMODD Live Probe 5 — trace numerical candidate fields")
    parser.add_argument("--phase-seconds", type=float, default=20)
    parser.add_argument("--interval", type=float, default=0.5)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Requer Windows.")
    if not 5 <= args.phase_seconds <= 45 or not 0.25 <= args.interval <= 3:
        parser.error("Duração de 5–45 s; intervalo de 0,25–3 s.")
    print("FMODD LIVE PROBE 5 — séries numéricas em offsets selecionados")
    print("Somente leitura. Sem alterações aos saves, memória ou apostas.")
    with open_supported_reader() as (_path, layout, module, reader):
        if layout.key != "fm24":
            raise RuntimeError("O FM24 não foi reconhecido.")
        engine = read_match_engine_state_from_reader(reader, layout, module.base_address)
        if not engine.get("active"):
            raise RuntimeError("Entra primeiro numa partida FM24.")
        base = module.base_address
        input("\n1/3 PAUSA o jogo e prime ENTER.")
        first_minute = prompt_minute("Minuto mostrado no FM24 (opcional, ex. 12): ")
        p1 = phase(reader, layout, base, "pausa_inicial", args.phase_seconds, args.interval)
        input("\n2/3 Prime ENTER, volta ao FM24 e RETOMA o jogo nos 5 segundos seguintes.")
        print("Começa dentro de 5 segundos...", flush=True)
        time.sleep(5)
        p2 = phase(reader, layout, base, "jogo_a_decorrer", args.phase_seconds, args.interval)
        input("\n3/3 PAUSA o FM24 e prime ENTER.")
        final_minute = prompt_minute("Minuto mostrado agora no FM24 (opcional): ")
        p3 = phase(reader, layout, base, "pausa_final", args.phase_seconds, args.interval)
    document = {
        "schema_version": 5,
        "type": "fmodd_live_selected_numeric_field_trace",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "phase_seconds": args.phase_seconds,
        "interval_seconds": args.interval,
        "manual_minutes": {"before": first_minute, "after": final_minute},
        "phases": compact((p1, p2, p3)),
        "note": "Campos são candidatos, não minuto/golos confirmados. Valores são apenas janelas numéricas limitadas.",
    }
    out = args.out or (Path(os.environ.get("USERPROFILE") or Path.home()) /
        "Documents" / "FMODD-Live-Diagnostics" / f"live_probe_v5_{datetime.now():%Y%m%d_%H%M%S}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nRelatório: {out}")
    print("Envia-me este JSON para analisarmos as séries numéricas.")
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
