"""Mutation check for W3-P2-T2 (failed-attempt alerting in audit.py).

Run from the project root:

    python tests\\mutation_w3_t2_alerts.py
    python tests\\mutation_w3_t2_alerts.py --report docs\\evidence\\w3_t2_mutations.md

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

A = "tests.test_alerts"
L = "tests.test_audit"

Q_FAIL = "\"SELECT detail FROM audit_log WHERE action = 'FAILED' AND ip = ? AND time >= ? ORDER BY id DESC\","
Q_COOL = "\"SELECT detail FROM audit_log WHERE action = 'ALERT' AND ip = ? AND time >= ?\","
Q_OWN = "\"WHERE action = 'ALERT' AND time >= ? AND INSTR(detail, ?) > 0 ORDER BY id DESC\","

# (id, file, exact text to find (must occur once), replacement, test module, what the bug would be)
MUTANTS = [
    # ---- policy and counting ------------------------------------------------------
    ("A1", "audit.py", "ALERT_THRESHOLD = 5", "ALERT_THRESHOLD = 6", A, "alert needs six failures, not five"),
    ("A2", "audit.py", "ALERT_WINDOW_SECONDS = 10 * 60", "ALERT_WINDOW_SECONDS = 15 * 60", A, "window is 15 minutes, not 10"),
    ("A3", "audit.py", "ALERT_COOLDOWN_SECONDS = 10 * 60", "ALERT_COOLDOWN_SECONDS = 0", A, "no cooldown"),
    ("A4", "audit.py", Q_FAIL, Q_FAIL.replace("action = 'FAILED' AND ", ""), A, "every action counts as a failure"),
    ("A5", "audit.py", Q_FAIL, Q_FAIL.replace("ip = ?", "ip IS NOT NULL AND ? IS NOT NULL"), A,
     "failures from all addresses are added together"),
    ("A16", "audit.py", Q_FAIL, Q_FAIL.replace("time >= ?", "time > ?"), A, "failure window edge is exclusive"),
    ("A17", "audit.py", Q_COOL, Q_COOL.replace("time >= ?", "time > ?"), A, "cooldown edge is exclusive"),
    # ---- atomicity -----------------------------------------------------------------
    ("A6", "audit.py", 'db.execute("BEGIN IMMEDIATE")', 'db.execute("BEGIN")', A,
     "deferred transaction: concurrent checks can both pass the cooldown test"),
    ("A7", "audit.py", "    if db.in_transaction:\n        db.commit()\n", "", A,
     "a transaction already open on the connection breaks the check"),
    ("A15", "audit.py", "        (ip, now, detail),\n    )\n", "        (ip, now, detail),\n    )\n    db.commit()\n", A,
     "each alert committed separately (a failure leaves a partial alert)"),
    ("A27", "audit.py", "    except BaseException:\n        db.rollback()\n        raise", "    except BaseException:\n        raise",
     A, "no rollback after an error"),
    ("A26", "audit.py", '    if not isinstance(ip, str) or not ip.strip():\n        raise ValueError("ip must be a non-empty string")\n    ip = _clean(ip, MAX_IP_LENGTH)\n\n    db = get_db()',
     "    ip = ip if isinstance(ip, str) else str(ip)\n\n    db = get_db()", A, "ip type not validated"),
    # ---- global and owner alerts ----------------------------------------------------
    ("A21", "audit.py", "d.startswith(_GLOBAL_ALERT_PREFIX) for d in alerted", "False for d in alerted", A,
     "global alert repeated on every failure"),
    ("A23", "audit.py", '_GLOBAL_ALERT_PREFIX = "scope=global; "', '_GLOBAL_ALERT_PREFIX = "document_id=1; owner_id=1; "', A,
     "global alert carries owner metadata (leaks into an owner view)"),
    ("A8", "audit.py", "                if owner_id not in already:", "                if True:", A,
     "owner alert repeated on every failure"),
    ("A24", "audit.py", "latest_document.setdefault(parsed[1], parsed[0])", "latest_document[parsed[1]] = parsed[0]", A,
     "owner alert names the oldest document instead of the newest"),
    ("A9", "audit.py", "    match = _OWNERSHIP.match(detail)", "    match = _OWNERSHIP.search(detail)", A,
     "ownership found anywhere in the text (forgeable from a reason)"),
    ("A28", "audit.py", "    return parsed[1] if parsed else None", "    return parsed[0] if parsed else None", A,
     "document ID mistaken for the owner ID"),
    # ---- owner query ---------------------------------------------------------------
    ("A11", "audit.py", "OWNER_ALERT_LOOKBACK_SECONDS = 24 * 60 * 60", "OWNER_ALERT_LOOKBACK_SECONDS = 48 * 60 * 60", A,
     "owner alerts shown for 48 hours"),
    ("A12", "audit.py", Q_OWN, Q_OWN.replace("DESC", "ASC"), A, "owner alerts oldest first"),
    ("A13", "audit.py", Q_OWN, Q_OWN.replace("action = 'ALERT' AND ", ""), A, "owner query returns non-alert rows"),
    ("A14", "audit.py", Q_OWN, Q_OWN.replace("time >= ?", "? IS NOT NULL"), A, "owner query has no 24-hour limit"),
    # ---- log_event integration -------------------------------------------------------
    ("A20", "audit.py", "            check_alert(ip)\n", "            pass\n", A, "FAILED events no longer run the alert check"),
    ("A18", "audit.py", "        except Exception as exc:\n            db.rollback()\n            current_app.logger.error",
     "        except ZeroDivisionError as exc:\n            db.rollback()\n            current_app.logger.error", A,
     "an alert-check error breaks the failed request"),
    ("A19", "audit.py", 'current_app.logger.error("Alert check failed (%s)", type(exc).__name__)',
     'current_app.logger.error("Alert check failed (%s) %s", type(exc).__name__, exc)', A,
     "exception text (and so the IP) reaches the application log"),
]

SOURCE_GLOBS = ["*.py", "schema.sql", "templates/*", "static/*", "tests/__init__.py",
                "tests/test_alerts.py", "tests/test_audit.py"]
TEST_MODULES = [A, L]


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
