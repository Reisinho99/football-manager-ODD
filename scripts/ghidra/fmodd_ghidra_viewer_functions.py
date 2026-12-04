# FMODD: Ghidra native function research for a verified FM24 executable.
# @category FMODD
#
# Run from Ghidra's Script Manager AFTER importing fm.exe and completing Auto Analysis.
# This is a read-only analysis script. It does NOT run the game's code.
# Exports only 5 bounded function bodies and metadata, not the full executable.
#
# GUI: run the script, choose an output JSON file when prompted.
# Headless: -postScript fmodd_ghidra_viewer_functions.py C:\\path\\report.json

import json
import re
from datetime import datetime
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

# RVA from the actual FM24 VTable Inspector report (4 Dec 2026).
TARGETS = [
    ("viewer_slot_0", 0x244AB0),
    ("viewer_slot_1", 0x244730),
    ("viewer_slot_2", 0x2448A0),
    ("viewer_slot_3", 0x244840),
    ("viewer_slot_4", 0x2447B0),
]
MAX_PSEUDOCODE = 14000
MAX_INSTRUCTIONS = 140
MAX_CALLS = 70
MAX_REFERENCES = 60


def get_output_file():
    args = getScriptArgs()
    if args and len(args) > 0 and args[0]:
        return str(args[0])
    return str(askFile("Save FMODD Ghidra function report", "Save"))


def rva_for(address, base):
    if address is None:
        return None
    diff = address.getOffset() - base.getOffset()
    if diff < 0:
        return None
    return "0x%x" % diff


def collect_instructions(fn, base):
    found = []
    calls = []
    it = currentProgram.getListing().getInstructions(fn.getBody(), True)
    while it.hasNext():
        inst = it.next()
        if len(found) < MAX_INSTRUCTIONS:
            found.append({
                "rva": rva_for(inst.getAddress(), base),
                "mnemonic": str(inst.getMnemonicString()),
                "text": str(inst).strip()[:180],
            })
        flow = inst.getFlowType()
        if flow is not None and flow.isCall() and len(calls) < MAX_CALLS:
            dests = inst.getFlows()
            calls.append({
                "at_rva": rva_for(inst.getAddress(), base),
                "targets": [rva_for(dest, base) for dest in dests][:12],
            })
        if len(found) >= MAX_INSTRUCTIONS and len(calls) >= MAX_CALLS:
            break
    return found, calls


def incoming_references(address, base):
    refs = []
    it = currentProgram.getReferenceManager().getReferencesTo(address)
    while it.hasNext() and len(refs) < MAX_REFERENCES:
        ref = it.next()
        refs.append({
            "from_rva": rva_for(ref.getFromAddress(), base),
            "type": str(ref.getReferenceType()),
        })
    return refs


def analyze_function(interface, base, label, rva):
    address = base.add(rva)
    fn = currentProgram.getFunctionManager().getFunctionAt(address)
    if fn is None:
        containing = currentProgram.getFunctionManager().getFunctionContaining(address)
        return {
            "label": label,
            "target_rva": "0x%x" % rva,
            "status": "function_not_defined",
            "containing_entry_rva": rva_for(containing.getEntryPoint(), base) if containing else None,
            "advice": "Review Ghidra auto analysis and executable image version.",
        }

    result = {
        "label": label,
        "target_rva": "0x%x" % rva,
        "status": "located",
        "function_name": str(fn.getName()),
        "entry_rva": rva_for(fn.getEntryPoint(), base),
        "body_size": int(fn.getBody().getNumAddresses()),
    }
    instructions, calls = collect_instructions(fn, base)
    result["instructions"] = instructions
    result["direct_calls"] = calls
    result["incoming_references"] = incoming_references(address, base)
    try:
        decompiled = interface.decompileFunction(fn, 35, ConsoleTaskMonitor())
        if decompiled and decompiled.decompileCompleted():
            decomp_fn = decompiled.getDecompiledFunction()
            text = str(decomp_fn.getC()) if decomp_fn else ""
            result["decompilation_available"] = bool(text)
            result["pseudocode_excerpt"] = text[:MAX_PSEUDOCODE]
            result["pseudocode_truncated"] = len(text) > MAX_PSEUDOCODE
        else:
            result["decompilation_available"] = False
            result["decompilation_error"] = (
                str(decompiled.getErrorMessage())[:500] if decompiled else "No result"
            )
    except Exception as exc:
        result["decompilation_available"] = False
        result["decompilation_error"] = str(exc)[:500]
    return result


def main():
    if currentProgram is None:
        raise RuntimeError("Import the FM24 fm.exe into Ghidra first.")
    base = currentProgram.getImageBase()
    decompiler = DecompInterface()
    if not decompiler.openProgram(currentProgram):
        raise RuntimeError("Ghidra decompiler could not open the imported program.")
    try:
        results = [
            analyze_function(decompiler, base, label, rva)
            for label, rva in TARGETS
        ]
    finally:
        decompiler.dispose()

    report = {
        "schema_version": 1,
        "type": "fmodd_ghidra_viewer_function_review",
        "program_name": str(currentProgram.getName()),
        "image_base_rva_zero": True,
        "program_language": str(currentProgram.getLanguageID()),
        "target_origin": "FM24 live viewer vtable 0x5604E38 slots 0..4, VTable Inspector 2026-12-04",
        "function_count": len(results),
        "functions": results,
        "limitations": (
            "Static decompilation is approximate; calls and references do not "
            "prove score ownership. No live FM24 process was accessed. "
            "Only bounded snippets of five functions were exported."
        ),
    }
    path = get_output_file()
    with open(path, "w") as out:
        out.write(json.dumps(report, indent=2, sort_keys=True))
    print("FMODD Ghidra report saved to: " + path)
    for result in results:
        print(result["label"] + " -> " + result["status"])


main()
