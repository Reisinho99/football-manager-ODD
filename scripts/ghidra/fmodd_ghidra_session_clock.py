# FMODD — FM24 GAME_MATCH_SESSION clock code triage
# @category FMODD
#
# Read-only Ghidra script; uses the exact FM24 build that produced the
# VTable Inspector report. This is static analysis, NOT a live write trace.
# Run after Ghidra Auto Analyze. Export a bounded JSON for review.
#
# GUI: choose the JSON destination when prompted.
# Headless: -postScript fmodd_ghidra_session_clock.py C:\\path\\clock_trace.json

import json
import re
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

# Observed native GAME_MATCH_SESSION vtable 0x5604F08, 30 initial slots.
# The list below comes from the user's real VTable Inspector report;
# function names and semantics have NOT been established.
VTABLE_RVA = 0x5604F08
SESSION_METHOD_RVAS = [
    0x2492E0, 0x2482A0, 0x2482D0, 0x246BA0, 0x246C60,
    0x2487F0, 0x249010, 0x248890, 0x248A30, 0x248B70,
    0x248AD0, 0x248C10, 0x248E00, 0x2486C0, 0x248790,
    0x248D60, 0x248CB0, 0x246CB0, 0x2488E0, 0x248920,
    0x248930, 0x248860, 0x248870, 0x248950, 0x248940,
    0x248960, 0x2452A0, 0x248170, 0x2481D0, 0x248230,
]
CLOCK_OFFSETS = [0xB8, 0xE8]
MAX_DIRECT_CALLEES_PER_ROOT = 10
MAX_FUNCTIONS = 100
MAX_INSTRUCTIONS_PER_FUNCTION = 600
MAX_DECOMPILE = 18
MAX_PSEUDOCODE = 11000
MAX_INCOMING = 14

# Ghidra may write displacements as 0xb8, B8h, or 184 in different views.
# Decimal 184/232 are deliberately NOT searched: too many false positives.
DISPLACEMENT = re.compile(r"(?i)(?<![0-9a-f])(?:0x0*b8|0*b8h|0x0*e8|0*e8h)(?![0-9a-f])")


def rva_of(address, base):
    if address is None:
        return None
    d = address.getOffset() - base.getOffset()
    return ("0x%x" % d) if d >= 0 else None


def get_output_file():
    args = getScriptArgs()
    if args and args[0]:
        return str(args[0])
    return str(askFile("Save FMODD clock-code report", "Save"))


def initial_functions(base):
    manager = currentProgram.getFunctionManager()
    found = []
    not_found = []
    for slot, rva in enumerate(SESSION_METHOD_RVAS):
        entry = base.add(rva)
        fn = manager.getFunctionAt(entry)
        if fn is None:
            not_found.append({"slot": slot, "rva": "0x%x" % rva})
        else:
            found.append((fn, "vtable_slot_%d" % slot, slot))
    return found, not_found


def collect_direct_callees(fn, base):
    listing = currentProgram.getListing()
    manager = currentProgram.getFunctionManager()
    out = []
    seen = set()
    iterator = listing.getInstructions(fn.getBody(), True)
    steps = 0
    while iterator.hasNext() and steps < MAX_INSTRUCTIONS_PER_FUNCTION:
        steps += 1
        ins = iterator.next()
        flow = ins.getFlowType()
        if flow is None or not flow.isCall():
            continue
        for address in ins.getFlows():
            other = manager.getFunctionAt(address)
            if other is None or other.isExternal():
                continue
            key = str(other.getEntryPoint())
            if key == str(fn.getEntryPoint()) or key in seen:
                continue
            seen.add(key)
            out.append(other)
            if len(out) >= MAX_DIRECT_CALLEES_PER_ROOT:
                return out
    return out


def inspect_body(fn, base):
    """Report likely memory operands with displacement B8/E8, not proved writes."""
    listing = currentProgram.getListing()
    iterator = listing.getInstructions(fn.getBody(), True)
    matches = []
    processed = 0
    while iterator.hasNext() and processed < MAX_INSTRUCTIONS_PER_FUNCTION:
        processed += 1
        ins = iterator.next()
        op = str(ins)
        if "[" not in op or "]" not in op or not DISPLACEMENT.search(op):
            continue
        near = []
        for off in CLOCK_OFFSETS:
            # Search only hexadecimal displacement; can be unrelated base register.
            patterns = [
                re.compile(r"(?i)(?<![0-9a-f])0x0*%x(?![0-9a-f])" % off),
                re.compile(r"(?i)(?<![0-9a-f])0*%xh(?![0-9a-f])" % off),
            ]
            if any(p.search(op) for p in patterns):
                near.append(hex(off))
        if near:
            matches.append({
                "instruction_rva": rva_of(ins.getAddress(), base),
                "instruction": op[:240],
                "offsets_textually_referenced": near,
                "access_direction": "unknown_needs_manual_validation",
            })
        if len(matches) >= 24:
            break
    return matches, processed, iterator.hasNext()


def callers(fn, base):
    refs = currentProgram.getReferenceManager().getReferencesTo(fn.getEntryPoint())
    out = []
    while refs.hasNext() and len(out) < MAX_INCOMING:
        item = refs.next()
        out.append({
            "from_rva": rva_of(item.getFromAddress(), base),
            "reference_type": str(item.getReferenceType()),
        })
    return out


def main():
    if currentProgram is None:
        raise RuntimeError("Import the same FM24 fm.exe build before running.")
    if "64" not in str(currentProgram.getLanguageID()):
        print("WARNING: Expected a 64-bit executable.")
    base = currentProgram.getImageBase()
    roots, missing = initial_functions(base)
    if not roots:
        raise RuntimeError("No matching session methods. Check executable build and Auto Analyze.")

    selected = []
    seen = set()
    for fn, role, slot in roots:
        key = str(fn.getEntryPoint())
        if key not in seen:
            selected.append((fn, [role], True))
            seen.add(key)
    # One direct-call level, bounded, to avoid a whole-program search.
    for fn, role, slot in roots:
        for called in collect_direct_callees(fn, base):
            key = str(called.getEntryPoint())
            if key in seen or len(selected) >= MAX_FUNCTIONS:
                continue
            selected.append((called, ["direct_callee_of_" + role], False))
            seen.add(key)
        if len(selected) >= MAX_FUNCTIONS:
            break

    results = []
    for fn, provenance, is_root in selected:
        matches, processed, truncated = inspect_body(fn, base)
        results.append({
            "function_entry_rva": rva_of(fn.getEntryPoint(), base),
            "name_assigned_by_ghidra": str(fn.getName()),
            "origin": provenance,
            "is_vtable_method": is_root,
            "instructions_inspected": processed,
            "instruction_limit_reached": truncated,
            "possible_clock_field_operands": matches,
            "incoming_references": callers(fn, base) if matches else [],
        })

    # Decompile only functions with textual evidence, not the entire call graph.
    candidates = [r for r in results if r["possible_clock_field_operands"]]
    interface = DecompInterface()
    if interface.openProgram(currentProgram):
        try:
            manager = currentProgram.getFunctionManager()
            for item in candidates[:MAX_DECOMPILE]:
                entry = base.add(int(item["function_entry_rva"], 16))
                fn = manager.getFunctionAt(entry)
                if fn is None:
                    continue
                try:
                    output = interface.decompileFunction(fn, 30, ConsoleTaskMonitor())
                    if output is not None and output.decompileCompleted():
                        dfn = output.getDecompiledFunction()
                        pseudo = str(dfn.getC()) if dfn else ""
                        item["pseudocode_excerpt"] = pseudo[:MAX_PSEUDOCODE]
                        item["pseudocode_truncated"] = len(pseudo) > MAX_PSEUDOCODE
                    else:
                        item["decompilation_error"] = (
                            str(output.getErrorMessage())[:350] if output else "no result"
                        )
                except Exception as exc:
                    item["decompilation_error"] = str(exc)[:350]
        finally:
            interface.dispose()

    report = {
        "schema_version": 1,
        "type": "fmodd_ghidra_session_clock_code_triage",
        "program_name": str(currentProgram.getName()),
        "language": str(currentProgram.getLanguageID()),
        "source_vtable_rva": hex(VTABLE_RVA),
        "known_dynamic_fields": {
            "session_plus_0xb8": "3835 -> 4691 in user test",
            "session_plus_0xe8": "2319 -> 2323 in user test",
        },
        "missing_methods": missing,
        "function_count": len(results),
        "functions_with_possible_displacements": len(candidates),
        "functions": results,
        "limitations": (
            "Heuristic textual displacement search; any hit may refer to a different "
            "object, or be a read rather than a write. No hit does not exclude "
            "inlined, indirect, or relocated code. Not a dynamic instruction trace "
            "and not proof of scoreboard ownership. RVAs depend on exact FM24 build."
        ),
    }
    destination = get_output_file()
    with open(destination, "w") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
    print("FMODD clock-code report: " + destination)
    print("Methods found: %d; functions scanned: %d; displacement hits: %d"
          % (len(roots), len(results), len(candidates)))


main()
