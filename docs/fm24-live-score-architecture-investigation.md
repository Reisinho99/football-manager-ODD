# FM24 live score — architecture investigation (4 December 2026)

**Status:** source-level and diagnostic evidence reviewed. **No confirmed automatic live score offset.** This is a research note, **not** a new Probe and not a claim that the game's UI renderer was traced.

## 1. Existing FMODD native object model

### Active in-match object route (verified by clock and checkpoint probes)

```
game_plugin.dll + layout.match_session_pointer_rva (FM24: 0x6374480)
  -> MATCH_SESSION_MANAGER [vtable RVA: 0x5836A90]
       +0x08 -> std::vector of active GAME_MATCH_SESSION*
          -> GAME_MATCH_SESSION [vtable RVA: 0x5604F08]
               +0x28 -> viewer-related std::vector, used for spectator detection
               +0xE8 -> minute candidate, verified only where value agrees with FM clock
               +0xB8 -> simulation ticks (240 ticks/minute, estimate)
```

Source: `src/tools/game_layout.py` (FM24 layout); `src/tools/preview_cup_odds.py:read_match_engine_state_from_reader`; `src/tools/live_match_clock.py:snapshot`. The match-session vector is the entry point; the `+0x28` viewer vector is currently only counted as spectator-view evidence, **not parsed as a scoreboard**.

### Fixture/result route (different graph; relation to active session not established)

```
FIXTURE [vtable RVA: 0x5A25F58]
    +0x08 -> home TEAM*
    +0x10 -> away TEAM*
    +0x18 -> result_or_state*
    +0x20 -> COMPETITION_SEASON*
    +0x28 -> STADIUM*
    +0x4C -> date/time code
FIXTURE_RESULT [vtable RVA: 0x5608078]
    +0x08 -> home TEAM*
    +0x10 -> away TEAM*
    +0x60 -> home goals (FM24 default offset 0x64? VERIFY BELOW)
    +0x68 -> away goals
    +0x70 -> result-event detail root
```

**Important correction:** `result_home_goals_offset` is the dataclass default `0x64`, while the FM24 layout explicitly overrides away to `0x68`. Use `layout.result_home_goals_offset` and `layout.result_away_goals_offset` as the authority, never the rough diagram labels. Exact offsets: HOME = **0x64**, AWAY = **0x68**. `FIXTURE` is parsed by `src/tools/initial_data_audit.py:parse_fixture_from_raw`; `FIXTURE_RESULT` by `parse_completed_result_from_raw`. `src/tools/refresh_memory_core.py:scan_result_addresses` scans known vtables to locate completed results.

The `FIXTURE.result_or_state` pointer is a **high-priority untested join candidate**; this code names the field but does not establish a validated live-score interpretation.

## 2. UI/scoreboard source: what is and is not known

The FM24 UI evidently renders a scoreboard, but this repository does **not** contain the native FM24 scoreboard renderer or a traced path from the display to a `GAME_MATCH_SESSION` field. Therefore any claim that a specific object is the UI's score provider would be speculative. A definitive reverse trace requires inspection of the user's loaded FM24 process/binary (e.g. native symbols or controlled read-only debugging); this source review alone cannot do it.

The **specific lead** already in the repository is the viewer-related vector at `GAME_MATCH_SESSION+0x28`, visible in `read_match_engine_state_from_reader`: rather than treat raw bytes at this offset as random pointers, decode/validate the vector header and selectively identify its element types. Also inspect whether the actively selected fixture's `result_or_state` points to a typed in-progress object. Do not equate viewer-vector membership with score validity; this is only an entry point.

A separate older `src/tools/probe_prematch_object_graph.py` contains literals `selectedfixture`, `HomeTeam`, `AwayTeam`, with hard-coded PID/addresses from a past snapshot. These are exploratory strings/addresses, not portable verified score fields and **must not** be reused as stable offsets.

## 3. Native goal events already decoded by FMODD

FM24-specific result encoding (`src/tools/game_layout.py`, `initial_data_audit.py:_read_result_event_records`):

- `FIXTURE_RESULT + layout.result_event_root_offset` = **+0x70** -> detail root; its beginning is a 24-byte vector header.
- Vector elements have **8 bytes**: little-endian `<IHH` = `scorer_match_id: u32`, `flags: u16`, `minute_code: u16`.
- `flags & 1` denotes away goal (otherwise home).
- `reconcile_fm24_result_event_summary` excludes `flags & 0x400` and normalizes events according to time and final-score evidence; flags `0x300` may participate in ambiguous/extra-time reconciliation. **Do not infer that either specifically means 'VAR disallowed goal'** without an observed live vector before and after the decision.
- `parse_goal_events` validates that side-counts reconcile with the goal fields before producing goal details. It is called for validated results from the archive, not for unverified live objects.

Therefore an event-based scoreboard is technically conceivable but **not established**. We should capture a strongly typed live vector rather than assume that the archived vector updates in-play.

## 4. All user checkpoints retained as evidence

| Source file | Real-game observation | Score checkpoints | Stable captured blocks | Confirmed live score fields |
|---|---|---|---:|---|
| `live_score_probe_v8_20261204_010345.json` | Sporting–Basileia, includes goal removed after referee decision | 0-0 → 1-0 → 2-0 → 1-0 → 2-0 → 2-1 | 18 each | none |
| `live_score_probe_v9_20261204_015400.json` | Rio Ave–Sporting, Sporting second goal at 91' | 0-0 → 0-1 → 0-2 | 46–47 | none; away correlates only |
| `live_score_probe_v9_20261204_021749.json` | Sporting–Benfica | 0-0 → 0-1 → 0-2 → 1-2 | 38 | none; home only single transition |
| `live_score_probe_v10_20261204_023306.json` | Marselha–Sporting | 0-0 → 1-0 → 1-1 → 2-1 | 320–321 | none |
| `live_score_probe_v11_20261204_030554.json` | User-observed match, clubs not identified in JSON | 0-0 → 0-1 → 1-1 → 2-1 → 3-1 | 321 | none |

Every report had zero memory read failures and a validated native session for each checkpoint. **All five** report `known_fixture_result_structures: []`. That proves only that no typed `FIXTURE_RESULT` was seen in the bounded sampled graph, **not** that the live renderer never uses such an object.

### Strongest but still unconfirmed correlations

Probe 11 away paths `session_0_ptr_0x2a8_ptr_0x38 + 0x18` and `session_0_ptr_0x2d0_ptr_0x30 + 0x7C` each followed 0→1→1→1→1 without contradiction across checkpoints. This only tests **one away-goal increment**. Probe 11's home candidates failed to follow three increments with zero contradictions. The Probe 11 report explicitly retained only the first 100 per-transition candidates and top 100 ranked, even though the second transition generated 193 home candidates: **ranking is truncated and not exhaustive**.

Paths differ between separate games. The path naming `session_0_ptr_<offset>_ptr_<offset>` does **not** prove a stable identity across captures (target addresses can change); never treat a path-label match as an object-identity proof.

### Clock caveat

FM24 in-match `+0xE8` was read as an integer minute in a verified UI test, and returned 91 for the second Sporting goal vs Rio Ave at 91'. In other tests the same offset returned hexadecimal `0x616, 0x617, 0x654, 0x65b` or implausible high values. Clock needs validation per reader/snapshot; reject invalid readings. Do not infer bit packing from current evidence.

## 5. Targeted next experiment, **not** another generic score correlator

Perform **one** purpose-built, read-only structural verification while a live match is open:

1. Validate module build, `MATCH_SESSION_MANAGER` and one `GAME_MATCH_SESSION`. Revalidate vtables/identity before each read.
2. **Decode** the `GAME_MATCH_SESSION+0x28` vector header, not its raw bytes. Enumerate at most a small bounded count of linked viewer elements, read their vtable identities and selected non-sensitive numeric status; report only module-relative vtable RVAs, vector counts, link status and bounded integer diffs.
3. Independently resolve the currently selected fixture by existing `FIXTURE` validation (home/away/date/competition), then **inspect `FIXTURE+0x18 result_or_state` vtable/type**. If it is `FIXTURE_RESULT`, validate its teams and score; if it is another type, report type-only (no guess).
4. If and **only if** a typed `FIXTURE_RESULT` is demonstrably linked to the active fixture, inspect its `+0x70` compact event vector using the existing parser and compare against goal counters before/after a confirmed goal or referee reversal.
5. Where a viewer object is found, seek its relationship to the active fixture/result **by typed pointer relation**, not by numerical coincidence. The UI-render function itself is not in this repo; real UI flow requires targeted runtime/binary tracing or game-side instrumentation.
6. Read only; never modify memory, save data, market odds or sessions. Validate same-game identity, stable sampled snapshot and read bounds. Export type/relationship summary only. Do not publish a live score until a separate in-game validation reproduces both sides and an annulment.

**Decision gate:** No more rounds of user-played matches until the first structural inspection demonstrates at least one typed connection (`GAME_MATCH_SESSION → viewer or FIXTURE → active result/event`). Otherwise, return to binary/runtime UI tracing; another number search would be low value.

## Limitations

This review uses GitHub repository source and five user-supplied JSON probes. Neither the FM24 executable nor a live Windows FM24 process is accessible in this environment, so actual in-game UI call stacks and live object pointers cannot be verified here. Hypotheses are explicitly separated from observed fields.
