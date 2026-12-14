"""Mutation checks for Attack 4 upload validation and filename handling.

Run from the project root:

    .\\.venv\\Scripts\\python.exe tests\\attacks\\mutation_w3_attack4.py

Each defect is applied to an isolated temporary source copy. Local environment
files, databases, uploads, and the virtual environment are never copied.
"""

import argparse
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
FOCUSED = (
    "tests.attacks.test_attack4_validation.SecureUploadEvidenceTests."
    "test_invalid_uploads_are_rejected_without_storage_or_database_rows"
)
MUTANTS = [
    (
        "U1",
        [("validation.py", "if ext not in ALLOWED_EXTENSIONS:", "if False:")],
        FOCUSED,
        "unsupported extension is no longer rejected for its extension",
    ),
    (
        "U2",
        [("validation.py", "if not data:", "if False:")],
        FOCUSED,
        "empty upload is no longer rejected as empty",
    ),
    (
        "U3",
        [("validation.py", "if len(data) > MAX_SIZE:", "if False:")],
        FOCUSED,
        "oversized upload is no longer rejected",
    ),
    (
        "U4",
        [
            (
                "validation.py",
                'if "/" in name or "\\\\" in name or "\\x00" in name:',
                "if False:",
            ),
        ],
        FOCUSED,
        "forward-slash traversal-looking name reaches storage",
    ),
    (
        "U5",
        [("validation.py", "error = _check_image(data, ext)", "error = None")],
        FOCUSED,
        "corrupt image parser check is bypassed",
    ),
    (
        "U6",
        [
            ("validation.py", "if not data.startswith(_MAGIC[ext]):", "if False:"),
            ("validation.py", "if img.format != _PIL_FORMAT[ext]:", "if False:"),
            ("validation.py", "if source.format != _PIL_FORMAT[ext]:", "if False:"),
        ],
        FOCUSED,
        "content and extension consistency checks are bypassed",
    ),
    (
        "U7",
        [("app.py", "len(original_name) > 255", "False")],
        "tests.attacks.test_attack4_validation.SecureUploadEvidenceTests."
        "test_filename_length_is_rejected_before_storage",
        "overlong filename bypasses the route limit",
    ),
]


def copy_sources(destination):
    patterns = (
        "*.py",
        "schema.sql",
        "tests/**/*.py",
        "templates/**/*.html",
        "static/**/*",
        "vulnerable_app/**/*.py",
        "vulnerable_app/schema.sql",
    )
    for pattern in patterns:
        for source in ROOT.glob(pattern):
            if source.is_file():
                target = destination / source.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)


def clean_environment():
    excluded = {
        "SECRET_KEY", "DOC_KEY", "DATABASE_PATH", "UPLOAD_DIR", "PYTHONPATH",
        "FLASK_APP", "FLASK_RUN_HOST", "FLASK_RUN_PORT", "FLASK_DEBUG",
    }
    environment = {key: value for key, value in os.environ.items() if key not in excluded}
    environment.update({
        "SECRET_KEY": secrets.token_hex(32),
        "DOC_KEY": secrets.token_hex(32),
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    return environment


def run_test(folder, selector):
    return subprocess.run(
        [sys.executable, "-W", "error::DeprecationWarning", "-m", "unittest", "-q", selector],
        cwd=folder,
        env=clean_environment(),
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )


def apply_mutation(folder, replacements):
    for relative, old, new in replacements:
        target = folder / relative
        text = target.read_text(encoding="utf-8")
        if text.count(old) != 1:
            raise RuntimeError("mutation anchor not unique in %s" % relative)
        target.write_text(text.replace(old, new), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", help="write the mutation results as Markdown")
    args = parser.parse_args()

    rows = []
    survivors = []
    with tempfile.TemporaryDirectory(prefix="sdd-attack4-mutations-") as directory:
        root = Path(directory)
        baseline = root / "baseline"
        baseline.mkdir()
        copy_sources(baseline)
        print("Baseline:")
        for selector in (
            "tests.attacks.test_attack4_validation",
            "tests.test_validation",
        ):
            result = run_test(baseline, selector)
            print("  %s: %s" % (selector, "PASS" if result.returncode == 0 else "FAIL"))
            if result.returncode != 0:
                print((result.stdout + result.stderr)[-3000:])
                print("Baseline must pass before mutation results are meaningful.")
                return 2

        print("\nMutants (each must be caught):")
        for mutant_id, replacements, selector, description in MUTANTS:
            work = root / ("mutant_" + mutant_id)
            shutil.copytree(baseline, work)
            try:
                apply_mutation(work, replacements)
                result = run_test(work, selector)
            except Exception as exc:
                print("  %s: ERROR (%s)" % (mutant_id, type(exc).__name__))
                survivors.append(mutant_id)
                rows.append((mutant_id, description, "ERROR"))
                continue
            status = "caught" if result.returncode != 0 else "SURVIVED"
            print("  %s: %s - %s" % (mutant_id, status, description))
            rows.append((mutant_id, description, status))
            if result.returncode == 0:
                survivors.append(mutant_id)

    print("\nCaught %d of %d. Survivors: %s" %
          (len(MUTANTS) - len(survivors), len(MUTANTS), survivors or "none"))

    if args.report:
        lines = [
            "# Attack 4 mutation results",
            "",
            "| ID | Injected defect | Result |",
            "|---|---|---|",
        ]
        lines.extend("| %s | %s | %s |" % row for row in rows)
        lines.extend(["", "Survivors: %s" % (survivors or "none"), ""])
        Path(args.report).write_text("\n".join(lines), encoding="utf-8")
    return 0 if not survivors else 1


if __name__ == "__main__":
    sys.exit(main())
