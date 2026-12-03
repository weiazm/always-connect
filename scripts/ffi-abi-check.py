#!/usr/bin/env python3
"""Check Swift -> Rust parameters for incompatible ABI types (DESIGN.md §79.5).

Swift declares the Rust functions with @_silgen_name, i.e. with Swift's
own calling convention, while Rust defines them extern "C". For Bool and
8/16-bit parameters the two disagree: Rust's C side assumes the caller
zero- or sign-extended the value, Swift does not. On Apple Silicon this
happened to work; on Intel a Bool arrived as false (CI, 2026-12-01).
So such values cross as 32-bit integers on both sides.
Swift String also cannot be passed as a C string. Use withCString and declare
an UnsafePointer<CChar> for a Rust *const c_char parameter.

Fails if any @_silgen_name declaration in Sources/ or core/scripts/ has
such a parameter, or any Rust extern "C" fn that Swift declares has one.

    python3 scripts/ffi-abi-check.py
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SWIFT_NARROW = {"Bool", "UInt8", "Int8", "UInt16", "Int16", "CBool", "CChar",
                "CSignedChar", "CUnsignedChar", "CShort", "CUnsignedShort"}
RUST_NARROW = {"bool", "u8", "i8", "u16", "i16", "c_char", "c_uchar", "c_schar",
               "c_short", "c_ushort", "libc::c_char", "std::ffi::c_char"}


def params_after(text, start):
    """The parameter list text from just after '(' to its matching ')'."""
    depth, i = 1, start
    while depth:
        c = text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        i += 1
    return text[start:i - 1]


def split_top(params):
    out, depth, cur, prev = [], 0, "", ""
    for c in params:
        if c in "(<[":
            depth += 1
        elif c in ")]" or (c == ">" and prev != "-"):
            depth -= 1
        if c == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += c
        prev = c
    out.append(cur)
    return [p.strip() for p in out if p.strip()]


def param_type(param):
    # Swift "_ name: Type" / Rust "name: Type"; the type is after the first
    # top-level colon.
    return param.split(":", 1)[1].strip() if ":" in param else ""


problems = []
declared = set()
silgen = re.compile(r'@_silgen_name\("([^"]+)"\)\s*(?:(?:private|fileprivate|internal|public)\s+)?func\s+\w+\s*\(')
for folder in ("Sources", "core/scripts"):
    for path in sorted((ROOT / folder).rglob("*.swift")):
        text = path.read_text()
        for m in silgen.finditer(text):
            declared.add(m.group(1))
            for p in split_top(params_after(text, m.end())):
                if param_type(p) in SWIFT_NARROW | {"String", "Swift.String"}:
                    line = text[:m.start()].count("\n") + 1
                    problems.append(f"{path.relative_to(ROOT)}:{line}: {m.group(1)} takes {p}")

extern = re.compile(r'extern\s+"C"\s+fn\s+(\w+)\s*\(')
for path in sorted((ROOT / "core/src").rglob("*.rs")):
    text = path.read_text()
    for m in extern.finditer(text):
        if m.group(1) not in declared:
            continue
        for p in split_top(params_after(text, m.end())):
            if param_type(p) in RUST_NARROW:
                line = text[:m.start()].count("\n") + 1
                problems.append(f"{path.relative_to(ROOT)}:{line}: {m.group(1)} takes {p}")

if problems:
    print("\n".join(problems))
    print(f"{len(problems)} incompatible Swift -> Rust parameter(s): "
          "use 32-bit integers for narrow values and C pointers for strings", file=sys.stderr)
    sys.exit(1)
print(f"ffi abi: {len(declared)} Swift declarations checked for incompatible parameters")
