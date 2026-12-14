"""Mutation checks for W3-P2-T4 image sanitization and per-view watermarks.

Run from the project root:

    python tests\\mutation_w3_p2_t4.py

The runner copies only source and tests into temporary folders, introduces one bug
per mutant, and runs its focused test module. It never mutates the working tree or
copies runtime data, secrets, keys, databases, uploads, or the virtual environment.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

VALIDATION_TESTS = "tests.test_validation"
WATERMARK_TESTS = "tests.test_watermark"

MUTANTS = [
    (
        "V1",
        "validation.py",
        "data, error = _sanitize_image(data, ext)",
        "data, error = (data, None)",
        VALIDATION_TESTS,
        "return accepted source image bytes without sanitization",
    ),
    (
        "V2",
        "validation.py",
        "image = ImageOps.exif_transpose(source)",
        "image = source",
        VALIDATION_TESTS,
        "ignore EXIF orientation",
    ),
    (
        "V3",
        "validation.py",
        "if len(clean_data) > MAX_SIZE:",
        "if False:",
        VALIDATION_TESTS,
        "allow a re-encoded image larger than 5 MiB",
    ),
    (
        "V4",
        "validation.py",
        'image.save(\n                    output,\n                    format="JPEG",\n                    quality=95,\n                    optimize=True,\n                )',
        'image.save(\n                    output,\n                    format="JPEG",\n                    quality=95,\n                    optimize=True,\n                    exif=source.getexif().tobytes(),\n                )',
        VALIDATION_TESTS,
        "carry EXIF metadata into the re-encoded JPEG",
    ),
    (
        "W1",
        "watermark.py",
        'f"Viewer IP: {clean[\'ip\']}"',
        '"Viewer IP: omitted"',
        WATERMARK_TESTS,
        "omit the viewer IP from visible watermark text",
    ),
    (
        "W2",
        "watermark.py",
        'f"Viewed (UTC): {clean[\'viewed_at\']}"',
        '"Viewed (UTC): omitted"',
        WATERMARK_TESTS,
        "omit the UTC view time from visible watermark text",
    ),
]

SOURCE_GLOBS = [
    "*.py",
    "tests/__init__.py",
    "tests/test_validation.py",
    "tests/test_watermark.py",
    "tests/test_watermark_hidden.py",
    "tests/pdf_samples.py",
]


def copy_sources(destination):
    for pattern in SOURCE_GLOBS:
        for source in ROOT.glob(pattern):
            if source.is_file():
                target = destination / source.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)


def run_tests(folder, module):
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("DOC_KEY", "SECRET_KEY", "DATABASE_PATH")
    }
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::DeprecationWarning",
            "-m",
            "unittest",
            "-f",
            "-q",
            module,
        ],
        cwd=folder,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )
    return result.returncode, result.stdout + result.stderr


def main():
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp) / "base"
        copy_sources(base)
        print("Baseline (unmodified copy):")
        for module in (VALIDATION_TESTS, WATERMARK_TESTS):
            code, output = run_tests(base, module)
            print(f"  {module}: {'PASS' if code == 0 else 'FAIL'}")
            if code != 0:
                print(output[-1500:])
                return 2

        print(f"\nMutants ({len(MUTANTS)}): each must make its test module fail.")
        survivors = []
        for mutant_id, rel, old, new, module, description in MUTANTS:
            work = Path(tmp) / f"m_{mutant_id}"
            shutil.copytree(base, work)
            target = work / rel
            text = target.read_text(encoding="utf-8")
            if text.count(old) != 1:
                print(f"  {mutant_id} ANCHOR ERROR: expected one match in {rel}")
                survivors.append(mutant_id)
                continue
            target.write_text(text.replace(old, new), encoding="utf-8", newline="")
            code, _ = run_tests(work, module)
            status = "caught" if code != 0 else "SURVIVED"
            print(f"  {mutant_id:3} {status:9} {rel}: {description}")
            if code == 0:
                survivors.append(mutant_id)
            shutil.rmtree(work)

    print(f"\nCaught {len(MUTANTS) - len(survivors)} of {len(MUTANTS)}. Survivors: {survivors or 'none'}")
    return 0 if not survivors else 1


if __name__ == "__main__":
    sys.exit(main())
