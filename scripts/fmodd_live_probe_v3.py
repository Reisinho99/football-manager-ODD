"""FM24 Live Probe 3 — target actual validated match-session objects.

Uses existing FMODD native-match-session vector detection. Samples the
contained GAME_MATCH_SESSION objects rather than arbitrary pointers in the
manager. Only change counts and offsets are written, never raw memory.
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

from tools.preview_cup_odds import (
    decode_vector_header,
    open_supported_reader,
    read_match_engine_state_from_reader,
)

READ_BYTES = 4096
MAX_SESSIONS = 8


def session_addresses(reader, layout, base):
    manager_rva = layout.match_session_pointer_rva
    manager_vtable_rva = layout.match_session_vtable_rva
    session_vtable_rva = getattr(layout, "game_match_session_vtable_rva", None)
    if None in (manager_rva, manager_vtable_rva, session_vtable_rva):
        raise RuntimeError("Esta versão FM24 não tem os layouts de sessão necessários.")
    manager = reader.ptr(base + manager_rva)
    if not manager or reader.ptr(manager) != base + manager_vtable_rva:
        raise RuntimeError("O gestor de sessões FM24 não foi validado.")
    vector = reader.bytes(manager + 8, 24)
    header = decode_vector_header(vector, 8, 4096, 4096, allow_null_empty=True) if vector else None
    if header is None:
        raise RuntimeError("O vetor de sessões FM24 não é válido.")
    if header[3] == 0:
        return [], 0
    count = min(header[3], MAX_SESSIONS)
    slots = reader.bytes(header[0], count * 8)
    if not slots or len(slots) != count * 8:
        raise RuntimeError("Não foi possível ler a lista de sessões.")
    found = []
    for (address,) in struct.iter_unpack("<Q", slots):
        if address and reader.ptr(address) == base + session_vtable_rva:
            found.append(address)
    return found, header[3]


def capture(reader, layout, base):
    # Reuse the same native detector that FMODD itself uses.
    engine = read_match_engine_state_from_reader(reader, layout, base)
    addresses, total = session_addresses(reader, layout, base)
    objects = {}
    for address in addresses:
        payload = reader.bytes(address, READ_BYTES)
        if payload and len(payload) == READ_BYTES:
            objects[address] = payload
    return {
        "known": bool(engine.get("known")),
        "active": bool(engine.get("active")),
        "session_count": total,
        "valid_session_count": len(addresses),
        "readable_session_count": len(objects),
    }, objects


def observe(reader, layout, base, label, seconds, interval):
    steps = max(2, int(seconds / interval) + 1)
    summary = {"phase": label, "samples": steps, "active_samples": 0,
               "session_detected_samples": 0, "valid_session_samples": 0,
               "readable_session_samples": 0, "changes": {}}
    previous = {}
    for i in range(steps):
        if i:
            time.sleep(interval)
        state, objects = capture(reader, layout, base)
        summary["active_samples"] += int(state["active"])
        summary["session_detected_samples"] += int(state["session_count"] > 0)
        summary["valid_session_samples"] += int(state["valid_session_count"] > 0)
        summary["readable_session_samples"] += int(state["readable_session_count"] > 0)
        for index, (address, payload) in enumerate(sorted(objects.items())):
            # Only compare the same session object; avoid false changes on allocation turnover.
            prior = previous.get(address)
            if prior is not None:
                key = str(index)
                counts = summary["changes"].setdefault(key, {})
                for offset, (old, new) in enumerate(zip(prior, payload)):
                    if old != new:
                        offset_key = hex(offset)
                        counts[offset_key] = counts.get(offset_key, 0) + 1
        previous = objects
        if i in (0, steps - 1):
            print(f"  {label} {i+1}/{steps}: ativa={state['active']} "
                  f"sessoes={state['session_count']} validadas={state['valid_session_count']}", flush=True)
    return summary


def consolidate(phases):
    paused, running, paused_again = phases
    rows = []
    keys = set(paused["changes"]) | set(running["changes"]) | set(paused_again["changes"])
    for key in sorted(keys):
        left = paused["changes"].get(key, {})
        active = running["changes"].get(key, {})
        right = paused_again["changes"].get(key, {})
        offsets = set(left) | set(active) | set(right)
        for offset in offsets:
            a = active.get(offset, 0)
            p = left.get(offset, 0) + right.get(offset, 0)
            if a or p:
                rows.append({"session_index": int(key), "offset": offset,
                             "during_play": a, "during_pause": p,
                             "score": a - 2 * p})
    return sorted(rows, key=lambda x: (-x["score"], -x["during_play"], x["session_index"]))[:100]


def main():
    parser = argparse.ArgumentParser(description="Diagnóstico FM24 Live 3 — sessões de partida reais")
    parser.add_argument("--phase-seconds", type=float, default=15)
    parser.add_argument("--interval", type=float, default=0.5)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Esta ferramenta requer Windows.")
    if not 5 <= args.phase_seconds <= 60 or not 0.25 <= args.interval <= 5:
        parser.error("Fases de 5 a 60s e intervalo de 0,25 a 5s.")
    print("FMODD LIVE PROBE 3 — sessões nativas, só leitura")
    print("Abre um jogo FM24. Não altera o jogo, odds, saldo ou saves.")
    with open_supported_reader() as (_path, layout, module, reader):
        if layout.key != "fm24":
            raise RuntimeError("É necessário um FM24 com layout reconhecido.")
        base = module.base_address
        input("\n1/3 PAUSA o jogo e pressiona ENTER para observar 15 segundos.")
        a = observe(reader, layout, base, "pausa_inicial", args.phase_seconds, args.interval)
        input("\n2/3 Prime ENTER, volta ao FM24 e RETOMA o jogo na contagem de 5 segundos.")
        print("A iniciar observação em 5 segundos...", flush=True)
        time.sleep(5)
        b = observe(reader, layout, base, "jogo_a_decorrer", args.phase_seconds, args.interval)
        input("\n3/3 PAUSA novamente o jogo e pressiona ENTER.")
        c = observe(reader, layout, base, "pausa_final", args.phase_seconds, args.interval)
    rows = consolidate((a, b, c))
    result = {
        "schema_version": 3,
        "type": "fmodd_live_native_match_sessions",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "phase_seconds": args.phase_seconds,
        "interval_seconds": args.interval,
        "phases": [
            {key: value for key, value in item.items() if key != "changes"}
            for item in (a, b, c)
        ],
        "candidate_offsets": rows,
        "note": "Os offsets não são minutos nem golos confirmados. Sem memória bruta, IDs de clubes, endereços absolutos ou dados de conta.",
    }
    out = args.out or (Path(os.environ.get("USERPROFILE") or Path.home()) /
        "Documents" / "FMODD-Live-Diagnostics" / f"live_probe_v3_{datetime.now():%Y%m%d_%H%M%S}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSessão ativa em {b['active_samples']}/{b['samples']} leituras durante o jogo.")
    print(f"Offsets candidatos: {len(rows)}")
    print(f"Relatório: {out}")
    print("Envia-me este JSON e os minutos aproximados observados durante as três fases.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nCancelado.")
        raise SystemExit(130)
    except Exception as exc:
        print(f"\nNão foi possível concluir o teste: {exc}")
        raise SystemExit(1)
