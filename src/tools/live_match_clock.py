"""Read-only, experimental FM24 match-clock snapshot for the FMODD interface.

This is *not* tied to a particular fixture in the market catalogue. The
minute is obtained from a native validated GAME_MATCH_SESSION; sub-minute
position is an unverified 240-ticks/minute hypothesis based on Probe 5/6.
"""
from __future__ import annotations

import struct

from fm_collector.win32 import read_process_memory
from tools.preview_cup_odds import decode_vector_header, open_supported_reader

TICKS_PER_MINUTE = 240


def snapshot() -> dict:
    try:
        with open_supported_reader() as (_path, layout, module, reader):
            if layout.key != "fm24":
                return {"status": "unsupported_game", "source": "native_fm24"}
            base = module.base_address
            manager_rva = layout.match_session_pointer_rva
            manager_vtable_rva = layout.match_session_vtable_rva
            session_vtable_rva = getattr(layout, "game_match_session_vtable_rva", None)
            if None in (manager_rva, manager_vtable_rva, session_vtable_rva):
                return {"status": "unavailable", "source": "native_fm24"}
            manager = reader.ptr(base + manager_rva)
            if not manager or reader.ptr(manager) != base + manager_vtable_rva:
                return {"status": "no_match", "source": "native_fm24"}
            vector = reader.bytes(manager + 8, 24)
            header = decode_vector_header(vector, 8, 4096, 4096, allow_null_empty=True) if vector else None
            if header is None or not header[3]:
                return {"status": "no_match", "source": "native_fm24"}
            slots = reader.bytes(header[0], min(header[3], 8) * 8)
            if slots is None or len(slots) != min(header[3], 8) * 8:
                return {"status": "unavailable", "source": "native_fm24"}
            for (address,) in struct.iter_unpack("<Q", slots):
                if not address or reader.ptr(address) != base + session_vtable_rva:
                    continue
                raw = read_process_memory(reader.process, address, 0xF0)
                if raw is None or len(raw) != 0xF0:
                    continue
                minute = struct.unpack_from("<I", raw, 0xE8)[0]
                ticks = struct.unpack_from("<I", raw, 0xB8)[0]
                if minute > 150 or ticks > 150 * TICKS_PER_MINUTE * 2:
                    return {"status": "invalid", "source": "native_fm24"}
                sim_minute = ticks // TICKS_PER_MINUTE
                seconds = (ticks % TICKS_PER_MINUTE) // 4
                return {
                    "status": "active",
                    "source": "native_fm24",
                    "minute": minute,
                    "seconds_estimated": seconds,
                    "simulation_minute": sim_minute,
                    "minute_consistent_with_ticks": sim_minute == minute,
                    "seconds_experimental": True,
                    "fixture_identity_verified": False,
                }
            return {"status": "unavailable", "source": "native_fm24"}
    except (OSError, RuntimeError, ValueError):
        return {"status": "unavailable", "source": "native_fm24"}
