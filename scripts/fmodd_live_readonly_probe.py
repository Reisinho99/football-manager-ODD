"""Read-only FM24 live match-session research probe.

Samples a small, validated match-session object at user-controlled phases.
Never writes into FM24, never changes FMODD saves/odds/wallet, and never
persists raw memory, names, account data, or full snapshots.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path

from fm_collector.win32 import open_process
from tools.initial_data_audit import Reader, select_process_layout
from tools.capture_match_session import (
    FM24_MATCH_SESSION_POINTER_RVA,
    FM24_MATCH_SESSION_VTABLE_RVA,
)

SAMPLE_BYTES = 16 * 1024
PHASES = (
    ("paused", "Abre um jogo FM24 e coloca-o em PAUSA. Prime ENTER"),
    ("running", "Deixa o jogo avançar 20-30 segundos reais e volta aqui. Prime ENTER"),
    ("paused_again", "Pausa novamente o jogo e prime ENTER"),
    ("event_or_advanced", "Avança mais alguns minutos (ou espera por um golo) e prime ENTER"),
)

def snapshot() -> tuple[int, bytes]:
    pid, _process_path, layout = select_process_layout()
    if layout.key != "fm24":
        raise RuntimeError("Esta ferramenta suporta apenas FM24.")
    with open_process(pid) as process:
        module = layout.module(process)
        if not module:
            raise RuntimeError("O módulo do FM24 não foi encontrado.")
        reader = Reader(process, module.base_address, layout)
        session_addr = reader.ptr(module.base_address + FM24_MATCH_SESSION_POINTER_RVA)
        if not session_addr:
            raise RuntimeError("Ainda não foi encontrada uma sessão de jogo ativa.")
        expected = module.base_address + FM24_MATCH_SESSION_VTABLE_RVA
        if reader.ptr(session_addr) != expected:
            raise RuntimeError("A estrutura encontrada não corresponde à sessão FM24 esperada.")
        payload = reader.bytes(session_addr, SAMPLE_BYTES)
        if payload is None or len(payload) != SAMPLE_BYTES:
            raise RuntimeError("A sessão de jogo não está totalmente acessível para leitura.")
        return session_addr, payload

def differences(before: bytes, after: bytes) -> dict[str, object]:
    changed = [i for i, (a, b) in enumerate(zip(before, after)) if a != b]
    clusters = []
    for offset in changed:
        if clusters and offset <= clusters[-1][1] + 1:
            clusters[-1][1] = offset
        else:
            clusters.append([offset, offset])
    return {
        "changed_bytes": len(changed),
        "changed_ranges": len(clusters),
        "sample_ranges_hex": [
            {"start": hex(left), "end": hex(right), "length": right - left + 1}
            for left, right in clusters[:80]
        ],
        "range_list_truncated": len(clusters) > 80,
    }

def main() -> int:
    parser = argparse.ArgumentParser(description="Diagnóstico Live FM24, só de leitura, sem guardar memória bruta.")
    parser.add_argument("--out", type=Path, default=None, help="Ficheiro JSON de saída, opcional")
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Este programa só funciona no Windows.")
    print("FMODD LIVE — diagnóstico experimental (só leitura)")
    print("Não fecha o FM24 nem altera apostas, saldo ou saves. Pressiona Ctrl+C para cancelar.")
    captures = []
    for label, prompt in PHASES:
        input("\n" + prompt + "\n")
        address, payload = snapshot()
        print(f"Fase {label}: sessão identificada; {len(payload)} bytes lidos.")
        captures.append((label, address, payload))
    result = {
        "schema_version": 1,
        "type": "fmodd_live_readonly_offsets",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "sample_bytes": SAMPLE_BYTES,
        "note": "Só indicadores de alterações de offsets; nenhum conteúdo da memória foi guardado.",
        "comparisons": [],
    }
    for (a_label, a_addr, a_bytes), (b_label, b_addr, b_bytes) in zip(captures, captures[1:]):
        if a_addr != b_addr:
            entry = {"from": a_label, "to": b_label, "session_changed": True}
        else:
            entry = {"from": a_label, "to": b_label, "session_changed": False,
                     **differences(a_bytes, b_bytes)}
        result["comparisons"].append(entry)
        print(f"{a_label} -> {b_label}: " + (
            "sessão mudou" if entry["session_changed"] else
            f"{entry['changed_bytes']} bytes alterados em {entry['changed_ranges']} intervalos"
        ))
    output = args.out or (
        Path(os.environ.get("USERPROFILE") or Path.home()) / "Documents"
        / "FMODD-Live-Diagnostics" / f"live_probe_{datetime.now():%Y%m%d_%H%M%S}.json"
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print("\nDiagnóstico criado em:", output)
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nCancelado.")
        raise SystemExit(130)
    except Exception as exc:
        print("\nNão foi possível efetuar a leitura:", exc)
        raise SystemExit(1)
