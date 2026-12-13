"""Mutation check for W3-P2-T1 (stego.py and the hidden mark in watermark.py).

Run from the project root:

    python tests\\mutation_w3_t1_stego.py
    python tests\\mutation_w3_t1_stego.py --report docs\\evidence\\w3_t1_mutations.md

For each entry below it copies only source files (never .env, keys, databases, uploads
or the virtual environment) into a temporary folder, breaks ONE thing in the copy, runs
the matching test module there and expects it to FAIL. A mutant that is not caught means
the tests would not notice that bug. Your working tree is never modified.

Exit code 0 only if the unmodified copy passes and every mutant was caught.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

T = "tests.test_stego"
H = "tests.test_watermark_hidden"

# (id, file, exact text to find (must occur once), replacement, test module, what the bug would be)
MUTANTS = [
    # ---- stego.py: frame layout -----------------------------------------------------
    ("S1", "stego.py", 'MAGIC = b"SDD3"', 'MAGIC = b"SDD2"', T, "wrong magic bytes"),
    ("S2", "stego.py", 'head = MAGIC + struct.pack(">H", len(payload))',
     'head = MAGIC + struct.pack("<H", len(payload))', T, "length written little-endian"),
    ("S14", "stego.py", "bit = (frame[i >> 3] >> (7 - (i & 7))) & 1", "bit = (frame[i >> 3] >> (i & 7)) & 1",
     T, "bits written LSB-first instead of MSB-first"),
    ("S13", "stego.py", "buffer[i] = (buffer[i] & 0xFE) | bit", "buffer[i] = (buffer[i] & 0xFC) | bit",
     T, "two low bits cleared instead of one"),
    ("S5", "stego.py", "    marked = img.copy()\n    marked.paste(", "    marked = img\n    marked.paste(",
     T, "embed modifies the caller's image"),
    # ---- stego.py: embed input rules ------------------------------------------------
    ("S3", "stego.py", "MAX_PAYLOAD_BYTES = 512", "MAX_PAYLOAD_BYTES = 1024", T, "payload limit raised to 1024"),
    ("S16", "stego.py", "    if not 1 <= len(payload) <= MAX_PAYLOAD_BYTES:", "    if not 0 <= len(payload) <= MAX_PAYLOAD_BYTES:",
     T, "empty payload accepted"),
    ("S4", "stego.py", "    if width < 1 or height < 1 or nbits > width * height * 3:  # before touching any pixel",
     "    if width < 1 or height < 1:", T, "capacity not checked before reading or writing pixels"),
    ("S22", "stego.py", '    if img.mode != "RGB":', "    if False:", T, "embed accepts non-RGB images"),
    ("S23", "stego.py", '    if not isinstance(text, str):\n        raise StegoError("text must be a string")',
     '    if False:\n        raise StegoError("text must be a string")', T, "embed does not check the text type"),
    # ---- stego.py: extract ----------------------------------------------------------
    ("S6", "stego.py", '    if struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF) != crc:', "    if False:",
     T, "CRC not verified"),
    ("S8", "stego.py", "    if header[:len(MAGIC)] != MAGIC:", "    if False:", T, "magic not verified"),
    ("S7", "stego.py", "    if not 1 <= length <= MAX_PAYLOAD_BYTES:", "    if not 1 <= length <= 65535:",
     T, "length above 512 accepted on extract"),
    ("S9", "stego.py", "    if total * 8 > capacity:", "    if False:", T,
     "frame larger than the image is read anyway"),
    ("S10", "stego.py", '    if img.mode not in ("RGB", "RGBA"):', '    if img.mode != "RGB":', T,
     "RGBA images no longer extract"),
    ("S11", "stego.py", '    if region.mode == "RGBA":', "    if False:", T, "alpha channel not dropped (misaligned bits)"),
    ("S12", "stego.py", "    region = img.crop((0, 0, width, _rows_needed(nbits, width)))",
     "    region = img.crop((0, 0, width, img.size[1]))", T, "whole image read instead of the first rows"),
    ("S15", "stego.py", '.decode("utf-8")  # strict: invalid UTF-8 is not a mark',
     '.decode("utf-8", errors="replace")  # strict: invalid UTF-8 is not a mark', T, "invalid UTF-8 repaired, not rejected"),
    # ---- stego.py: trace payload ----------------------------------------------------
    ("S17", "stego.py", '_LINK_ID = re.compile(r"[0-9A-F]{6}")', '_LINK_ID = re.compile(r"[0-9A-Fa-f]{6}")',
     T, "lowercase link IDs accepted"),
    ("S19", "stego.py", "_LINK_ID.fullmatch(value)", "_LINK_ID.match(value)", T, "link ID may carry trailing characters"),
    ("S18", "stego.py", "MAX_RECIPIENT_CHARS = 60", "MAX_RECIPIENT_CHARS = 61", T, "61-character recipient accepted"),
    ("S20", "stego.py", '    if _canonical(data["link"], data["recipient"]) != text:', "    if False:", T,
     "non-canonical JSON accepted"),
    ("S24", "stego.py", 'separators=(",", ":")', 'separators=(", ", ": ")', T, "payload no longer compact"),
    # ---- watermark.py ---------------------------------------------------------------
    ("W1", "watermark.py", '        stego.embed(stamped, payload).save(output, format="PNG")  # after the visible stamp',
     '        stamped.save(output, format="PNG")', H, "hidden mark never embedded"),
    ("W2", "watermark.py",
     '        stamped = _stamp(image, lines)\n        stego.embed(stamped, payload).save(output, format="PNG")  # after the visible stamp',
     '        marked = stego.embed(image, payload)\n        _stamp(marked, lines).save(output, format="PNG")',
     H, "mark embedded BEFORE the visible stamp (stamp overwrites it)"),
    ("W3", "watermark.py", '        raise WatermarkError("hidden watermark could not be embedded") from exc',
     '        return data, "image/png"', H, "embedding failure falls back to unwatermarked original"),
    ("W4", "watermark.py", 'stego.build_trace_payload(info["link_public_id"], info["recipient"])',
     'stego.build_trace_payload(info["link_public_id"], _clean_field("recipient", info["recipient"]))',
     H, "hidden recipient taken from the normalised visible text"),
    ("W5", "watermark.py", 'stego.build_trace_payload(info["link_public_id"], info["recipient"])',
     'stego.build_trace_payload(info["link_public_id"], info["recipient"] + info["ip"])',
     H, "viewer IP leaks into the hidden payload"),
]

SOURCE_GLOBS = ["*.py", "tests/__init__.py", "tests/test_stego.py", "tests/test_watermark_hidden.py",
                "tests/test_watermark.py", "tests/pdf_samples.py"]
TEST_MODULES = [T, H, "tests.test_watermark"]


def copy_sources(destination):
    for pattern in SOURCE_GLOBS:
        for source in ROOT.glob(pattern):
            if source.is_file():
                target = destination / source.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)


def run_tests(folder, module):
    env = {k: v for k, v in os.environ.items() if k not in ("DOC_KEY", "SECRET_KEY", "DATABASE_PATH")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run([sys.executable, "-m", "unittest", "-f", "-q", module], cwd=folder, env=env,
                            capture_output=True, text=True, timeout=600)
    return result.returncode, result.stdout + result.stderr


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", help="write a Markdown table to this path")
    args = parser.parse_args()

    ok = True
    lines = []
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp) / "base"
        copy_sources(base)
        print("Baseline (unmodified copy):")
        for module in TEST_MODULES:
            code, output = run_tests(base, module)
            print(f"  {module}: {'PASS' if code == 0 else 'FAIL'}")
            if code != 0:
                ok = False
                print(output[-1500:])
        if not ok:
            print("Baseline must pass before mutation results mean anything.")
            return 2

        print(f"\nMutants ({len(MUTANTS)}): each must make its test module fail.")
        survivors = []
        for mid, rel, old, new, module, bug in MUTANTS:
            work = Path(tmp) / f"m_{mid}"
            shutil.copytree(base, work)
            target = work / rel
            text = target.read_text(encoding="utf-8")
            if text.count(old) != 1:
                print(f"  {mid:4} ANCHOR NOT FOUND exactly once in {rel}: mutation was not applied")
                lines.append((mid, rel, bug, "ANCHOR ERROR"))
                survivors.append(mid)
                continue
            target.write_text(text.replace(old, new), encoding="utf-8", newline="")
            code, output = run_tests(work, module)
            status = "caught" if code != 0 else "SURVIVED"
            print(f"  {mid:4} {status:9} {rel}: {bug}")
            lines.append((mid, rel, bug, status))
            if code == 0:
                survivors.append(mid)
            shutil.rmtree(work, ignore_errors=True)

    print(f"\nCaught {len(MUTANTS) - len(survivors)} of {len(MUTANTS)}. Survivors: {survivors or 'none'}")
    if args.report:
        rows = ["| ID | File | Injected bug | Result |", "|---|---|---|---|"]
        rows += [f"| {m} | `{f}` | {b} | {s} |" for m, f, b, s in lines]
        Path(args.report).write_text("\n".join(rows) + "\n", encoding="utf-8")
    return 0 if not survivors else 1


if __name__ == "__main__":
    sys.exit(main())
