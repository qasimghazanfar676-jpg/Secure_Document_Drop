"""Mutation check for W3-P2-T3 (leak_trace.py and templates/leak_trace.html).

Run from the project root:

    python tests\\mutation_w3_t3_leak_trace.py
    python tests\\mutation_w3_t3_leak_trace.py --report docs\\evidence\\w3_t3_mutations.md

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

L = "tests.test_leak_trace"
E = "tests.test_leak_trace_integration"

Q = '"WHERE l.public_id = ? AND d.owner_id = ? AND l.recipient = ?"'
TEMPLATE = "templates/leak_trace.html"

# (id, file, exact text to find (must occur once), replacement, test module, what the bug would be)
MUTANTS = [
    # ---- the lookup ---------------------------------------------------------------
    ("L1", "leak_trace.py", Q, Q.replace("d.owner_id = ?", "? IS NOT NULL"), L, "lookup not scoped to the owner"),
    ("L2", "leak_trace.py", Q, Q.replace("l.recipient = ?", "? IS NOT NULL"), L, "recipient not compared"),
    ("L3", "leak_trace.py", Q, Q.replace("l.recipient = ?", "l.recipient = ? COLLATE NOCASE"), L,
     "recipient compared case-insensitively"),
    ("L4", "leak_trace.py", Q, Q.replace("l.recipient = ?", "l.recipient LIKE ?"), L, "recipient compared with LIKE"),
    ("L5", "leak_trace.py", Q, Q.replace("l.public_id = ?", "? IS NOT NULL"), L, "public ID not compared"),
    ("L6", "leak_trace.py", "    if row is None:\n        return _result(UNTRACEABLE)", "    if False:\n        return _result(UNTRACEABLE)",
     L, "no-row case not handled"),
    ("L15", "leak_trace.py", "        return _result(UNTRACEABLE)\n    return _result(MATCHED", "        return _result(INVALID)\n    return _result(MATCHED",
     L, "foreign or unknown link reported differently from other untraceable files"),
    # ---- upload handling ------------------------------------------------------------
    ("L8", "leak_trace.py", "not 0 < len(data) <= MAX_UPLOAD_BYTES", "not 0 < len(data)", L, "upload size limit not enforced"),
    ("L9", "leak_trace.py", "file_storage.read(MAX_UPLOAD_BYTES + 1)", "file_storage.read()", L, "whole upload read into memory"),
    ("L10", "leak_trace.py", "            or width > MAX_DIMENSION or height > MAX_DIMENSION\n", "", L, "dimension limit not enforced"),
    ("L11", "leak_trace.py", "            or width * height > MAX_PIXELS\n", "", L, "pixel limit not enforced"),
    ("L19", "leak_trace.py", "not isinstance(data, bytes) or ", "", L, "non-bytes read result not rejected"),
    ("L13", "leak_trace.py", '    if isinstance(owner_id, bool) or not isinstance(owner_id, int):\n        raise TypeError("owner_id must be an integer")\n',
     "", L, "owner_id type not checked"),
    # ---- template ------------------------------------------------------------------
    ("T1", TEMPLATE, "            {% include '_csrf.html' %}\n", "", L, "form without CSRF token"),
    ("T2", TEMPLATE, '              enctype="multipart/form-data">', "              >", L, "form not multipart"),
    ("T3", TEMPLATE, '                       name="document"', '                       name="file"', L, "file field renamed"),
    ("T4", TEMPLATE, "<strong>{{ result.recipient }}</strong>.", "<strong>{{ result.recipient|safe }}</strong>.", L,
     "recipient rendered unescaped"),
    ("T5", TEMPLATE, "This is a candidate match, not proof of who leaked the file.",
     "This file was leaked by this recipient.", L, "match presented as proof"),
    ("T6", TEMPLATE, 'action="/leak-trace"', 'action="/leak_trace"', L, "form posts to the wrong path"),
]

SOURCE_GLOBS = ["*.py", "schema.sql", "templates/*", "static/*", "tests/__init__.py", "tests/test_leak_trace.py",
                "tests/test_leak_trace_integration.py", "tests/test_stego.py", "tests/test_watermark.py",
                "tests/csrf_client.py", "tests/pdf_samples.py"]
TEST_MODULES = [L, E]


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
