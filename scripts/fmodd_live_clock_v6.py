"""FM24 Live Clock Probe 6 — validate native clock candidates against the match UI.

Read-only, bounded sampling of a validated GAME_MATCH_SESSION. The display
intentionally labels tick-derived seconds as experimental until demonstrated
across phases/other matches. Does not touch FMODD saves, betting or memory.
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

from fm_collector.win32 import read_process_memory
from tools.preview_cup_odds import (
    decode_vector_header, open_supported_reader, read_match_engine_state_from_reader,
)

TICKS_PER_MINUTE = 240  # Probe 5 hypothesis, not a confirmed engine constant.
READ_SIZE = 0xF0
MAX_MINUTE = 150


def parse_displayed_time(value):
    """Support M, MM:SS and 90+N, plus optional seconds in stoppage time."""
    text = value.strip().replace("’", "").replace("'", "")
    if not text:
        return None
    match = re.fullmatch(r"(\d{1,3})(?:\+(\d{1,2}))?(?::([0-5]\d))?", text)
    if not match:
        raise ValueError("Usa 14, 14:43, 45+2 ou 90+3:15.")
    minute = int(match.group(1))
    added = int(match.group(2) or 0)
    seconds = int(match.group(3) or 0)
    if minute > MAX_MINUTE or added > 30 or minute + added > MAX_MINUTE:
        raise ValueError("Minuto fora do intervalo permitido.")
    return {"minute": minute, "added": added, "seconds": seconds,
            "total_seconds": (minute + added) * 60 + seconds}


def request_reference(message):
    while True:
        try:
            return parse_displayed_time(input(message))
        except ValueError as exc:
            print(f"  {exc} Também podes deixar em branco.", flush=True)


def validated_session(reader, layout, base):
    pointer = layout.match_session_pointer_rva
    vtable = layout.match_session_vtable_rva
    session_vtable = getattr(layout, "game_match_session_vtable_rva", None)
    if None in (pointer, vtable, session_vtable):
        return None
    manager = reader.ptr(base + pointer)
    if not manager or reader.ptr(manager) != base + vtable:
        return None
    raw = reader.bytes(manager + 8, 24)
    header = decode_vector_header(
        raw, 8, 4096, 4096, allow_null_empty=True,
    ) if raw else None
    if header is None or not header[3]:
        return None
    slots = reader.bytes(header[0], min(header[3], 8) * 8)
    if not slots:
        return None
    for (address,) in struct.iter_unpack("<Q", slots):
        if address and reader.ptr(address) == base + session_vtable:
            return address
    return None


def read_clock(reader, layout, base):
    # Revalidate the actual session on every sample so a destroyed/recreated
    # viewer cannot silently yield stale or unrelated data.
    address = validated_session(reader, layout, base)
    if address is None:
        return {"status": "no_session"}
    raw = read_process_memory(reader.process, address, READ_SIZE)
    if raw is None or len(raw) != READ_SIZE:
        return {"status": "read_failed"}
    ticks_a, ticks_b, minute = (
        struct.unpack_from("<I", raw, 0xB8)[0],
        struct.unpack_from("<I", raw, 0xC0)[0],
        struct.unpack_from("<I", raw, 0xE8)[0],
    )
    if minute > MAX_MINUTE or ticks_a > MAX_MINUTE * TICKS_PER_MINUTE * 2:
        return {"status": "out_of_range"}
    inferred_minute = ticks_a // TICKS_PER_MINUTE
    return {
        "status": "ok",
        "minute_raw": minute,
        "ticks_a": ticks_a,
        "ticks_b": ticks_b,
        "tick_minute": inferred_minute,
        "tick_seconds": round((ticks_a % TICKS_PER_MINUTE) / 4.0, 2),
        "minute_matches_ticks": inferred_minute == minute,
    }


def fmt_clock(snapshot):
    if snapshot.get("status") != "ok":
        return f"[{snapshot.get('status')}]"
    minute = snapshot["minute_raw"]
    sec = snapshot["tick_seconds"]
    return (
        f"minuto nativo: {minute:03d}' | tempo estimado: "
        f"{snapshot['tick_minute']:03d}:{int(sec):02d} "
        f"(+{sec%1:.2f}s) | relacao 240: "
        f"{'OK' if snapshot['minute_matches_ticks'] else 'DIVERGE'}"
    )


def sample(reader, layout, base, seconds, interval):
    samples = []
    total = max(2, int(seconds / interval) + 1)
    start = time.monotonic()
    previous = None
    last_print = -99.0
    try:
        for i in range(total):
            if i:
                time.sleep(max(0.0, start + i * interval - time.monotonic()))
            row = read_clock(reader, layout, base)
            elapsed = round(time.monotonic() - start, 3)
            row = {"elapsed_seconds": elapsed, **row}
            samples.append(row)
            signature = (
                row.get("status"),
                row.get("minute_raw"),
                row.get("minute_matches_ticks"),
            )
            if signature != previous or elapsed - last_print >= 2.0:
                print(f"[{elapsed:6.1f}s] {fmt_clock(row)}", flush=True)
                previous = signature
                last_print = elapsed
    except KeyboardInterrupt:
        print("\nObservação terminada pelo utilizador.", flush=True)
    return samples


def result_summary(samples, before, after):
    good = [item for item in samples if item.get("status") == "ok"]
    counts = {}
    for item in samples:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    matches = sum(item["minute_matches_ticks"] for item in good)
    result = {
        "sample_count": len(samples),
        "readable_samples": len(good),
        "statuses": counts,
        "tick_minute_agreement_count": matches,
        "tick_minute_disagreement_count": len(good) - matches,
    }
    if good:
        result["first_native_minute"] = good[0]["minute_raw"]
        result["last_native_minute"] = good[-1]["minute_raw"]
        result["first_tick_minutes"] = good[0]["tick_minute"]
        result["last_tick_minutes"] = good[-1]["tick_minute"]
    for field, reference, observation in (
        ("before", before, good[0] if good else None),
        ("after", after, good[-1] if good else None),
    ):
        result[field + "_user_reference"] = reference
        if reference is not None and observation is not None:
            result[field + "_minute_difference"] = (
                int(observation["minute_raw"]) -
                int(reference["minute"] + reference["added"])
            )
            result[field + "_approx_second_difference"] = round(
                observation["ticks_a"] / 4.0 - reference["total_seconds"], 2
            )
            # Manual readings are entered at a different wall-clock instant,
            # so these differences are diagnostic, not accuracy metrics.
    return result


def main():
    parser = argparse.ArgumentParser(
        description="FMODD Live Clock 6 — validate real FM24 match-minute candidates"
    )
    parser.add_argument("--duration", type=float, default=75,
                        help="amostragem continua, em segundos (10 a 180)")
    parser.add_argument("--interval", type=float, default=0.5,
                        help="intervalo das leituras, em segundos (0.25 a 2)")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Esta ferramenta requer Windows.")
    if not 10 <= args.duration <= 180 or not 0.25 <= args.interval <= 2:
        parser.error("Duração de 10 a 180 s e intervalo de 0,25 a 2 s.")
    print("FMODD LIVE CLOCK 6.0 | FM24 | APENAS LEITURA")
    print("Objetivo: validar o minuto nativo (+0xE8) e os ticks (+0xB8).")
    print("Segundos calculados por /240 são EXPERIMENTAIS, não confirmados.")
    print("Inicia com a partida no ecrã, idealmente PAUSADA.")
    with open_supported_reader() as (_path, layout, module, reader):
        if layout.key != "fm24":
            raise RuntimeError("É necessário um FM24 com layout reconhecido.")
        engine = read_match_engine_state_from_reader(reader, layout, module.base_address)
        if not engine.get("active") or validated_session(
            reader, layout, module.base_address,
        ) is None:
            raise RuntimeError("Entra no ecrã de uma partida ativa do FM24.")
        reference_before = request_reference(
            "\nMinuto mostrado AGORA no FM24 (ex: 14:43; opcional): "
        )
        input(
            "\nPrime ENTER e volta ao FM24. A leitura começa em 5 segundos. "
            "Durante o teste podes retomar/pausar livremente. "
            "Pressiona Ctrl+C para terminar antes. "
        )
        print("A iniciar a leitura dentro de 5 segundos...", flush=True)
        time.sleep(5)
        samples = sample(
            reader, layout, module.base_address,
            args.duration, args.interval,
        )
        print("\nPausa o FM24 e lê o relógio no ecrã, depois volta aqui.")
        reference_after = request_reference(
            "Minuto final mostrado no FM24 (ex: 29:12; opcional): "
        )
    summary = result_summary(samples, reference_before, reference_after)
    # Store only numerical fields from the three known offsets; no raw
    # memory, heap references, player names, account balances or save IDs.
    document = {
        "schema_version": 6,
        "type": "fmodd_live_clock_candidate_validation",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "duration_seconds": args.duration,
        "interval_seconds": args.interval,
        "clock_hypothesis": {
            "minute_offset": "session+0xE8",
            "ticks_offset": "session+0xB8",
            "candidate_ticks_per_minute": TICKS_PER_MINUTE,
            "status": "experimental_unverified",
        },
        "summary": summary,
        "observations": samples,
        "note": "Os segundos e a escala de ticks são hipóteses. As referências manuais podem não corresponder ao mesmo instante das amostras.",
    }
    out = args.out or (
        Path(os.environ.get("USERPROFILE") or Path.home()) /
        "Documents" / "FMODD-Live-Diagnostics" /
        f"live_clock_v6_{datetime.now():%Y%m%d_%H%M%S}.json"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
    print("\nResumo:", json.dumps(summary, ensure_ascii=False))
    print("Relatório:", out)
    print("Envia-me o ficheiro JSON para comparar os dados com o FM24.")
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
