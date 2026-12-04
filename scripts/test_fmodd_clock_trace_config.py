"""Offline sanity check for the FM24 Ghidra session-clock script."""
from pathlib import Path
import ast
import re

script = Path(__file__).parent / "ghidra" / "fmodd_ghidra_session_clock.py"
content = script.read_text(encoding="utf-8")
compile(content, str(script), "exec")
tree = ast.parse(content)
values = None
for node in tree.body:
    if isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == "SESSION_METHOD_RVAS":
                values = ast.literal_eval(node.value)
assert values and len(values) == 30
assert len(set(values)) == 30
assert values[0] == 0x2492E0 and values[-1] == 0x248230
assert "MAX_FUNCTIONS = 100" in content
assert "0xB8" in content and "0xE8" in content
pattern = re.compile(r"(?i)(?<![0-9a-f])(?:0x0*b8|0*b8h|0x0*e8|0*e8h)(?![0-9a-f])")
assert pattern.search("MOV EAX,dword ptr [RCX + 0xb8]")
assert pattern.search("MOV EAX,dword ptr [RCX + 0xE8]")
assert not pattern.search("MOV EAX,0x1B8")
print("Session clock static triage script sanity checks passed.")
