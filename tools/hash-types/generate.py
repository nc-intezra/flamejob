#!/usr/bin/env python3
"""Regenerate flamejob's hash type names, formats and test examples from hashcat.

    tools/hash-types/generate.py <hashcat source dir> [hashcat binary]

Needs gcc, the hashcat source of the version the agents run, and a hashcat binary
of that same version. Writes, in crates/flamejob-core:

  src/hash_types.rs        the name table (the code around it is kept)
  src/hash_formats.rs      the format of every hash type
  tests/hash_examples.tsv  hashcat's example hash per type

How: every hashcat module declares its hash format to one shared parser,
input_tokenizer(). record.c replaces that parser with one that prints what it was
given; each module is compiled against it and fed example lines.

After moving to a new hashcat version, look at the modules listed as "NOTE" and
check whether PROBES or HAND below need a new entry.
"""
import json, os, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent.parent / "crates/flamejob-core"
MAX_EXAMPLE = 2000  # longer examples (LUKS containers) stay out of the repo

# Modules that choose between formats by looking at the line need one line per format.
_KEY = "*1*64*" + "a" * 64
_KEEPASS = [f"$keepass$*{v}*6000*222*" + "*".join(["a" * 64] * 6) + k for v in "12" for k in ("", _KEY)]
PROBES = {
    7100: ["$ml$1$a$b", "$pbkdf2-hmac-sha512$1.a.b"],
    13400: _KEEPASS, 29700: _KEEPASS,
}

# Formats written by hand, as ([signatures], [(attr, len, min, max, sep), ...]).
FIXED, FARTHEST, SIG, LEN, HEX = 1, 2, 8, 16, 128
_sig = lambda s: (FIXED | SIG, len(s), -1, -1, "")
_sum, _data = (LEN | HEX, 0, 32, 32, "$"), (LEN | HEX, 0, 64, 40960, "")
def _rc4(*formats):
    return [([s], [_sig(s), *mid, _sum, _data]) for s, mid in formats]
def _aes(sig, *tail):  # sig user$realm$[*spn*$]tail
    who = [(LEN, 0, 1, 512, "$")] * 2
    spn = [(LEN, 0, 0, 0, "*"), (0, 0, -1, -1, "*"), (LEN, 0, 0, 0, "$")]
    return [([sig], [_sig(sig), *who, *mid, *tail]) for mid in ([], spn)]
_hex = lambda n, sep="": (LEN | HEX, 0, n, n, sep)
HAND = {
    # These compute token lengths from the line itself, so a recording only fits it.
    13100: _rc4(("$krb5tgs$23$*", [(FARTHEST, 0, -1, -1, "*"), (LEN, 0, 0, 0, "$")]),
                ("$krb5tgs$23$", []), ("$krb5tgs$", [(LEN, 0, 0, 2048, ":")])),
    18200: _rc4(("$krb5asrep$23$", [(FARTHEST, 0, -1, -1, ":")]), ("$krb5asrep$23$", []),
                ("$krb5asrep$", [(FARTHEST, 0, -1, -1, ":")])),
    19600: _aes("$krb5tgs$17$", _hex(24, "$"), _data), 19700: _aes("$krb5tgs$18$", _hex(24, "$"), _data),
    28800: _aes("$krb5db$17$", _hex(32)), 28900: _aes("$krb5db$18$", _hex(64)),
    # These have a parser of their own; the signature is enough to name the family.
    **{m: [([s], [_sig(s), (0, 0, -1, -1, "")]) for s in ("$pkzip2$", "$pkzip$")]
       for m in (17200, 17210, 17220, 17225, 17230)},
}


def record(src, out, module, lines):
    exe = out / module.stem
    lzma = next(src.glob("deps/LZMA-SDK*/C"), src)
    subprocess.run(["gcc", "-w", "-O1", "-Wl,-w", "-std=gnu99", "-D_GNU_SOURCE", "-DMODULE_INTERFACE_VERSION_CURRENT=1",
                    "-Iinclude", "-IOpenCL", f"-I{lzma}", "-Isrc", "-I.", "-Wl,--unresolved-symbols=ignore-all",
                    "-o", exe, HERE / "record.c", module], cwd=src, check=True)
    r = subprocess.run([exe], input="\n".join(lines) + "\n", capture_output=True, text=True)
    formats = []
    for v in map(json.loads, r.stdout.splitlines()):
        f = (v["sigs"], [(a, n, lo, hi, chr(sep) if sep else "") for a, n, lo, hi, sep in v["tok"]])
        if f not in formats:
            formats.append(f)
    return formats


def rust_str(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main():
    src, binary = Path(sys.argv[1]).resolve(), sys.argv[2] if len(sys.argv) > 2 else "hashcat"
    run = lambda *a: subprocess.run([binary, *a], capture_output=True, text=True).stdout
    version = run("--version").strip()
    text = run("--example-hashes", "--machine-readable")
    info = {int(m): v for m, v in json.JSONDecoder().raw_decode(text[text.index("{"):])[0].items()}
    names = {m: v["name"] for m, v in sorted(info.items())}
    examples = {m: v["example_hash"] for m, v in sorted(info.items())
                if v.get("example_hash_format") == "plain" and v.get("example_hash")}

    # hashcat leaves these out of its own autodetection (each doubles for another type).
    skip = {m for m, v in info.items() if not v.get("autodetect_enabled", True)}

    formats = {}
    modules = sorted(src.glob("src/modules/module_*.c"))
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(os.cpu_count()) as pool:
        jobs = {}
        for module in modules:
            mode, code = int(module.stem[7:]), module.read_text(errors="replace")
            if mode in HAND:
                formats[mode] = HAND[mode]
            elif "input_tokenizer" in code:
                jobs[mode] = pool.submit(record, src, Path(tmp), module,
                                         [examples.get(mode, ""), "x", *PROBES.get(mode, [])])
                decode = code[code.index("\nint module_hash_decode ("):code.rindex("input_tokenizer (")]
                ifs = [i for i in re.findall(r"\bif \(.*\)", decode) if "ST_HEX" not in i]
                if ifs and mode not in PROBES:
                    print(f"NOTE {mode}: picks its format by a condition: {ifs[0]}")
            elif mode in examples:
                print(f"NOTE {mode} ({names.get(mode)}): has a parser of its own, not detected")
        formats.update({m: j.result() for m, j in jobs.items()})

    shared = {}
    for mode in sorted(formats):
        if mode in names and mode not in skip:
            for sigs, toks in formats[mode]:
                shared.setdefault((tuple(sigs), tuple(toks)), []).append(mode)
    rows = []
    for (sigs, toks), modes in shared.items():
        body = ", ".join(f"t({a}, {n}, {lo}, {hi}, {ord(sep) if sep else 0})" for a, n, lo, hi, sep in toks)
        rows.append(f"    Format {{ modes: &{modes}, signatures: &[{', '.join(map(rust_str, sigs))}], tokens: &[{body}] }},")
    notice = "".join(f"// {l}".rstrip() + "\n" for l in (src / "docs/license.txt").read_text().split("\n\n\n")[0].splitlines())
    (CORE / "src/hash_formats.rs").write_text(
        f"//! Generated by `tools/hash-types/generate.py` from hashcat {version}. Do not edit.\n//!\n"
        "//! The format of every hash type hashcat parses from a text line; see\n"
        "//! `hash_detect` for how it is used. Derived from hashcat's modules, which are\n"
        f"//! under this license:\n\n{notice}\n"
        "use crate::hash_detect::{t, Format};\n\n#[rustfmt::skip]\npub(crate) static FORMATS: &[Format] = &[\n"
        + "\n".join(rows) + "\n];\n")

    p = CORE / "src/hash_types.rs"
    table = "\n".join(f"    ({m}, {rust_str(n)})," for m, n in names.items())
    head, rest = p.read_text().split("static HASH_TYPES: &[(i32, &str)] = &[\n")
    p.write_text(re.sub(r"--help`, v[\d.]+", f"--help`, {version}", head)
                 + "static HASH_TYPES: &[(i32, &str)] = &[\n" + table + rest[rest.index("\n];"):])
    keep = {m: e for m, e in examples.items() if len(e) <= MAX_EXAMPLE and m not in skip}
    (CORE / "tests").mkdir(exist_ok=True)
    (CORE / "tests/hash_examples.tsv").write_text("".join(f"{m}\t{e}\n" for m, e in keep.items()))
    print(f"{len(names)} names, {len({m for v in shared.values() for m in v})} types detectable "
          f"({len(rows)} distinct formats), {len(keep)} examples kept")


main()
