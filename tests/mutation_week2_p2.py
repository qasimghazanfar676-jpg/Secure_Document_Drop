"""Mutation check for the Week 2 Person 2 modules (ratelimit.py, audit.py, watermark.py).

Run from the project root:

    python tests\\mutation_week2_p2.py
    python tests\\mutation_week2_p2.py --report docs\\evidence\\week2_p2_mutations.md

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

# (id, file, exact text to find (must occur once), replacement, test module, what the bug would be)
MUTANTS = [
    # ---- ratelimit.py -------------------------------------------------------------
    ("R1", "ratelimit.py", "MAX_FAILURES = 5", "MAX_FAILURES = 6", "tests.test_ratelimit",
     "locks on the 6th failure instead of the 5th"),
    ("R2", "ratelimit.py", "LOCKOUT_SECONDS = 15 * 60", "LOCKOUT_SECONDS = 5 * 60", "tests.test_ratelimit",
     "lockout lasts 5 minutes, not 15"),
    ("R3", "ratelimit.py", "WHEN locked_until IS NOT NULL AND locked_until > :now THEN failed_attempts\n",
     "WHEN locked_until IS NOT NULL AND locked_until > :now THEN failed_attempts + 1\n", "tests.test_ratelimit",
     "failures during a lock keep counting"),
    ("R4", "ratelimit.py", "WHEN locked_until IS NOT NULL AND locked_until > :now THEN locked_until\n",
     "WHEN locked_until IS NOT NULL AND locked_until > :now THEN :until\n", "tests.test_ratelimit",
     "blocked requests extend an active lockout"),
    ("R5", "ratelimit.py", "WHEN locked_until IS NOT NULL THEN 1\n",
     "WHEN locked_until IS NOT NULL THEN failed_attempts + 1\n", "tests.test_ratelimit",
     "no new cycle after a lock expires"),
    ("R6", "ratelimit.py", "return _parse_utc(locked_until) > _parse_utc(utcnow_str())",
     "return _parse_utc(locked_until) >= _parse_utc(utcnow_str())", "tests.test_ratelimit",
     "account stays locked one second too long (off-by-one at expiry)"),
    ("R7", "ratelimit.py", "    except ValueError:\n        return True", "    except ValueError:\n        return False",
     "tests.test_ratelimit", "a damaged locked_until value unlocks the account (fails open)"),
    ("R8", "ratelimit.py", "SET failed_attempts = 0, locked_until = NULL ", "SET failed_attempts = 0 ",
     "tests.test_ratelimit", "reset forgets to clear locked_until"),
    ("R8b", "ratelimit.py", "WHERE id = ? AND (locked_until IS NULL OR locked_until <= ?)",
     "WHERE id = ? AND ? IS NOT NULL", "tests.test_ratelimit", "reset clears an ACTIVE lockout (bypass)"),
    ("R9", "ratelimit.py", '"id": user_id},\n    )\n    db.commit()', '"id": user_id},\n    )',
     "tests.test_ratelimit", "register_failure does not commit"),
    ("R10", "ratelimit.py", "    now = utcnow_str()\n    until",
     '    now = utcnow_str()\n    db.execute("SELECT failed_attempts FROM users WHERE id = ?", (user_id,)).fetchone()\n    until',
     "tests.test_ratelimit", "read-then-write instead of one atomic UPDATE"),
    ("R11", "ratelimit.py", "        WHERE id = :id\n", "", "tests.test_ratelimit",
     "failure counter applied to every account"),
    ("R12", "ratelimit.py", "limiter = Limiter(key_func=get_remote_address,",
     'limiter = Limiter(key_func=lambda: __import__("flask").request.headers.get("X-Forwarded-For", "none"),',
     "tests.test_ratelimit", "rate limit keyed on a client-controlled header"),
    ("R13", "ratelimit.py",
     "def _check_user_id(user_id):\n    if isinstance(user_id, bool) or not isinstance(user_id, int):\n        raise TypeError",
     "def _check_user_id(user_id):\n    if False:\n        raise TypeError", "tests.test_ratelimit",
     "user_id type is not checked"),
    # ---- audit.py -----------------------------------------------------------------
    ("A1", "audit.py", 'if _owner_of(row["detail"]) == owner_id', "if True", "tests.test_audit",
     "owner 1 also sees owner 11 (substring match)"),
    ("A2", "audit.py", "r\"document_id=(0|[1-9][0-9]{0,17}); owner_id=(0|[1-9][0-9]{0,17})(?:; |\\Z)\"",
     "r\"document_id=([0-9]+); owner_id=([0-9]+)(?:; |\\Z)\"", "tests.test_audit",
     "leading zeros accepted in IDs"),
    ("A3", "audit.py", "_OWNERSHIP.match(detail)", "_OWNERSHIP.search(detail)", "tests.test_audit",
     "ownership read from anywhere in the text (forgeable)"),
    ("A4", "audit.py", "(?:; |\\Z)\"", "\"", "tests.test_audit", "trailing junk after the owner ID accepted"),
    ("A5", "audit.py", 'text = _SECRET_LIKE.sub("[redacted]", text)', "text = text", "tests.test_audit",
     "tokens and hashes written to the log"),
    ("A6", "audit.py", 'text = _CONTROL.sub(" ", text)', "text = text", "tests.test_audit",
     "control characters (log forging) kept"),
    ("A7", "audit.py", "    return text[:limit]", "    return text", "tests.test_audit",
     "no length cap on detail or ip"),
    ("A8", "audit.py", "    if action not in ACTIONS:", "    if False:", "tests.test_audit",
     "unknown action names accepted"),
    ("A9", "audit.py", "    db.commit()\n    if action ==", "    if action ==", "tests.test_audit",
     "log_event no longer commits"),
    ("A10", "audit.py", 'if action == "FAILED":', 'if action == "FAILED_":', "tests.test_audit",
     "FAILED no longer runs the alert check"),
    ("A11", "audit.py",
     "    if isinstance(owner_id, bool) or not isinstance(owner_id, int):\n        raise TypeError(",
     "    if False:\n        raise TypeError(", "tests.test_audit", "owner_id type is not checked"),
    ("A12", "audit.py", "ORDER BY id DESC", "ORDER BY id ASC", "tests.test_audit", "oldest events first"),
    ("A13", "audit.py", '{key: row[key] for key in ("id", "link_id", "action", "ip", "time", "detail")}',
     "row", "tests.test_audit", "returns sqlite rows instead of plain dicts"),
    ("A14", "audit.py", "    if link_id is not None and (isinstance(link_id, bool) or not isinstance(link_id, int)):",
     "    if False:", "tests.test_audit", "link_id type is not checked"),
    ("A15", "audit.py", "    if not isinstance(ip, str) or not ip.strip():", "    if False:", "tests.test_audit",
     "empty or non-string ip accepted"),
    ("A16", "templates/audit.html", '{{ log.detail if log.detail else "-" }}',
     '{{ (log.detail if log.detail else "-") | safe }}', "tests.test_audit",
     "detail rendered without HTML escaping (stored XSS)"),
    ("A17", "templates/audit.html", "{{ log.ip }}", "{{ log.ip | safe }}", "tests.test_audit",
     "ip rendered without HTML escaping"),
    # ---- watermark.py -------------------------------------------------------------
    ("W1", "watermark.py",
     '    image = _render_pdf_first_page(data) if mime == "application/pdf" else _open_image(data, mime)\n',
     '    try:\n        image = _render_pdf_first_page(data) if mime == "application/pdf" else _open_image(data, mime)\n'
     '    except WatermarkError:\n        return data, "image/png"\n', "tests.test_watermark",
     "falls back to returning the ORIGINAL bytes when decoding fails"),
    ("W2", "watermark.py", "    if mime not in _ALLOWED_MIMES:", "    if False:", "tests.test_watermark",
     "mime allow-list removed"),
    ("W3", "watermark.py", "            or width * height > MAX_PIXELS\n        ):", "            or False\n        ):",
     "tests.test_watermark", "pixel budget not enforced (decompression bomb)"),
    ("W4", "watermark.py", "    if min(width, height) >= MIN_DIMENSION:\n        return image\n",
     "    return image\n", "tests.test_watermark", "small images are no longer enlarged"),
    ("W4b", "watermark.py", "    if max(size) > MAX_DIMENSION or size[0] * size[1] > MAX_PIXELS:",
     "    if False:", "tests.test_watermark", "enlarging is not bounded by the size limits"),
    ("W5", "watermark.py", "        image = ImageOps.exif_transpose(image)", "        image = image",
     "tests.test_watermark", "EXIF orientation ignored (sideways document)"),
    ("W6", "watermark.py", '    if image.mode in ("RGBA", "LA", "PA") or "transparency" in image.info:',
     "    if False:", "tests.test_watermark", "transparent areas not flattened onto white"),
    ("W7", "watermark.py", "    for row in range(-1, rows - 1):", "    for row in range(0, 1):",
     "tests.test_watermark", "watermark only on the top rows (not tiled across the page)"),
    ("W8", "watermark.py", "        f\"Issued to: {clean['recipient']}\",\n", "", "tests.test_watermark",
     "recipient line missing from the watermark"),
    ("W9", "watermark.py", "        f\"FOR {clean['purpose'].upper()} ONLY\",\n", "", "tests.test_watermark",
     "purpose line missing from the watermark"),
    ("W10", "watermark.py", "        f\"Link #{clean['link_public_id']} | {clean['viewed_at']}\",\n", "",
     "tests.test_watermark", "public link ID and time missing from the watermark"),
    ("W11", "watermark.py", "                        math.sqrt(MAX_PDF_RENDER_PIXELS / (width_pt * height_pt)),\n",
     "                        1e9,\n", "tests.test_watermark", "PDF render size not bounded by the pixel budget"),
    ("W12", "watermark.py", "                        MAX_DIMENSION / max(width_pt, height_pt),\n",
     "                        1e9,\n", "tests.test_watermark", "PDF render not bounded by the dimension limit"),
    ("W13", "watermark.py", "                        and 0 < width_pt <= MAX_PDF_PAGE_POINTS\n",
     "                        and 0 < width_pt\n", "tests.test_watermark", "absurd PDF page width accepted"),
    ("W14", "watermark.py", "    if not isinstance(data, bytes):", "    if False:", "tests.test_watermark",
     "data type not checked"),
    ("W15", "watermark.py", "    if not isinstance(info[\"ip\"], str):", "    if False:", "tests.test_watermark",
     "ip type not checked"),
    ("W16", "watermark.py", "    if len(text) > limit:", "    if False:", "tests.test_watermark",
     "field length not capped"),
    ("W17", "watermark.py",
     '    text = "".join(" " if unicodedata.category(c) in _BIDI_AND_FORMAT else c for c in text)\n', "",
     "tests.test_watermark", "control, zero-width and bidi characters not removed"),
    ("W18", "watermark.py", "    if not data or len(data) > MAX_INPUT_BYTES:", "    if not data:",
     "tests.test_watermark", "input size not capped"),
    ("W19", "watermark.py", "    if rows * cols > MAX_TILES:", "    if False:", "tests.test_watermark",
     "no ceiling on the number of tiles"),
    ("W20", "watermark.py", "        with _PDFIUM_LOCK:", "        if True:", "tests.test_watermark",
     "PDFium called from several threads at once (no lock)"),
    ("W21", "watermark.py", "                    bitmap = page.render(scale=scale, may_draw_forms=False)",
     "                    bitmap = page.render(scale=scale)", "tests.test_watermark",
     "PDF form drawing enabled (not observable by these tests)"),
    ("W22", "watermark.py", "    if not isinstance(info, dict):", "    if False:", "tests.test_watermark",
     "info type not checked"),
    ("W23", "watermark.py", "        image = Image.open(io.BytesIO(data), formats=[_PIL_FORMAT[mime]])",
     "        image = Image.open(io.BytesIO(data))", "tests.test_watermark",
     "image format not tied to the declared mime type"),
]

SOURCE_GLOBS = ["*.py", "schema.sql", "templates/*", "static/*", "tests/__init__.py",
                "tests/test_ratelimit.py", "tests/test_audit.py", "tests/test_watermark.py"]
TEST_MODULES = ["tests.test_ratelimit", "tests.test_audit", "tests.test_watermark"]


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