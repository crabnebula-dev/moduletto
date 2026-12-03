#!/usr/bin/env python3
"""Check that computations under `moduletto::dit::with_dit` run while
PSTATE.DIT is set, by reading the emitted AArch64 assembly.

1. Probes (src/lib.rs): for every probe and every optimisation level, the
   probe's target instruction must appear between the `msr DIT` that sets
   the bit and the one that restores it. For the `unchecked` probes, which
   have no fallback path, every occurrence must.
2. The library itself: no function of moduletto may contain an empty DIT
   interval (two `msr DIT` with no instruction between them), the shape of
   the defect in the 2026-12-03 external review, finding M01.

    python3 tests/dit_codegen/check.py [--target aarch64-unknown-linux-gnu]

Runs on the host by default, which must be AArch64. With --target, the
target's std and a linker for it are needed: the library is also a cdylib,
which cargo links even as a dependency. CI runs it natively instead.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OPT_LEVELS = ["1", "2", "3", "s", "z"]
TARGET = {
    "probe_mul": r"mul|madd",
    "probe_mulhi": r"umulh",
    "probe_div": r"udiv",
    "probe_ct_mul": r"mul|madd|smulh",
    "probe_move_closure": r"mul|madd",
    "probe_by_ref": r"mul|madd",
    "probe_unchecked_mul": r"mul|madd",
    "probe_unchecked_ct_mul": r"mul|madd|smulh",
}
INSN = re.compile(r"^\s+([a-z][a-z0-9.]*)\b")
LABEL = re.compile(r"^(_?[A-Za-z_][\w.$]*):")


def functions(asm: str) -> dict[str, list[str]]:
    """Function name -> instruction lines (mnemonic and operands)."""
    out: dict[str, list[str]] = {}
    current = None
    for line in asm.splitlines():
        m = LABEL.match(line)
        if m and not m.group(1).startswith(("L", ".L", "Ltmp", "lCPI")):
            # Mach-O prefixes symbols with "_"; compare names without it.
            current = m.group(1).lstrip("_")
            out.setdefault(current, [])
            continue
        if current is None:
            continue
        if INSN.match(line) and not line.strip().startswith("."):
            out[current].append(line.split("//")[0].split(";")[0].strip())
    return out


def dit_writes(body: list[str]) -> list[int]:
    # LLVM prints the register as DIT or by its encoding, depending on the target CPU.
    return [i for i, l in enumerate(body) if re.match(r"msr\s+(DIT|S3_3_C4_C2_5)\b", l, re.I)]


def executed(fns: dict[str, list[str]], lines: list[str], depth: int = 0) -> list[str]:
    """`lines`, with every call to a function of the same file (the machine
    outliner's OUTLINED_FUNCTION_*, or an out-of-line monomorphised helper)
    replaced by that function's instructions."""
    out = []
    for l in lines:
        out.append(l)
        m = re.match(r"bl\s+_?([\w.$]+)", l)
        if m and depth < 4:
            callee = fns.get(m.group(1).lstrip("_"))
            if callee:
                out += executed(fns, callee, depth + 1)
    return out


def emit(cwd: Path, target: str | None, out: Path, cargo_args: list[str], rustc_args: list[str]) -> str:
    """Build with cargo rustc and write the crate's assembly to `out`."""
    out.parent.mkdir(parents=True, exist_ok=True)
    out.unlink(missing_ok=True)
    cmd = ["cargo", "rustc", "--release", "-q"]
    if target:
        cmd += ["--target", target]
    cmd += cargo_args + ["--", *rustc_args, "--emit", f"asm={out}"]
    subprocess.run(cmd, cwd=cwd, check=True)
    return out.read_text()


def check_probes(target: str | None) -> list[str]:
    errors = []
    for opt in OPT_LEVELS:
        asm = emit(HERE, target, HERE / "target" / "asm" / f"probe-O{opt}.s", [], ["-C", f"opt-level={opt}"])
        fns = functions(asm)
        for name, pattern in TARGET.items():
            body = fns.get(name)
            if body is None:
                errors.append(f"opt-level={opt}: {name} not found")
                continue
            writes = dit_writes(body)
            if len(writes) < 2:
                errors.append(f"opt-level={opt}: {name} has {len(writes)} msr DIT")
                continue
            first, last = writes[0], writes[-1]
            is_target = lambda l: re.match(rf"({pattern})\s", l)
            inside = [l for l in executed(fns, body[first + 1 : last]) if is_target(l)]
            outside = [l for l in executed(fns, body[:first] + body[last + 1 :]) if is_target(l)]
            listing = "\n    " + "\n    ".join(body)
            if not inside:
                errors.append(f"opt-level={opt}: {name}: no {pattern} inside the DIT interval{listing}")
            elif name.startswith("probe_unchecked") and outside:
                errors.append(f"opt-level={opt}: {name}: {pattern} outside the DIT interval{listing}")
        print(f"probes, opt-level={opt}: {len(TARGET)} checked")
    return errors


def check_library(target: str | None) -> list[str]:
    errors = []
    for features in ["", "getrandom"]:
        cargo_args = ["--lib", "--crate-type", "rlib"] + (["--features", features] if features else [])
        out = HERE / "target" / "asm" / f"moduletto-{features or 'default'}.s"
        fns = functions(emit(ROOT, target, out, cargo_args, []))
        intervals = 0
        for name, body in fns.items():
            writes = dit_writes(body)
            for a, b in zip(writes, writes[1:]):
                intervals += 1
                if b == a + 1:
                    errors.append(f"library ({features or 'default'}): empty DIT interval in {name}")
        if intervals == 0:
            errors.append(f"library ({features or 'default'}): no DIT writes found at all")
        print(f"library ({features or 'default features'}): {intervals} DIT intervals checked")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", help="an AArch64 target triple; the host by default")
    target = ap.parse_args().target
    errors = check_probes(target) + check_library(target)
    for e in errors:
        print("FAIL:", e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
