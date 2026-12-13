"""Mutation checks for the Attack 2 login and recipient-access controls.

Run from the project root:

    .\\.venv\\Scripts\\python.exe tests\\mutation_w3_attack2.py

The runner copies source and tests into temporary folders, applies one defect per
copy, and expects the focused test to fail. It never edits the working tree or
copies local environment files, databases, uploads, or virtual environments.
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
MUTANTS = [
    (
        "L1",
        [
            (
                "auth.py",
                'user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()\n'
                "        if user is None or is_locked(user):",
                'user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()\n'
                "        if user is None:",
            ),
            (
                "auth.py",
                'if fresh is None or fresh["password_hash"] != user["password_hash"] or is_locked(fresh):',
                'if fresh is None or fresh["password_hash"] != user["password_hash"]:',
            ),
        ],
        "tests.test_week2_integration.Week2SecurityIntegrationTests.test_lockout_correct_password_and_expiry",
        "correct password accepted despite an active lock",
    ),
    (
        "L2",
        [
            (
                "auth.py",
                '@auth_bp.route("/login", methods=["GET", "POST"])\n'
                '@limiter.limit("10 per minute", per_method=False)\n'
                "def login():",
                '@auth_bp.route("/login", methods=["GET", "POST"])\n'
                "def login():",
            ),
        ],
        "tests.test_week2_integration.Week2SecurityIntegrationTests.test_ten_synthetic_login_failures_then_429",
        "login route no longer rate limited",
    ),
    (
        "L3",
        [
            (
                "app.py",
                '@app.route("/s/<token>", methods=["GET", "POST"])\n'
                '@limiter.limit("20 per minute", per_method=False)\n'
                "def recipient_access(token):",
                '@app.route("/s/<token>", methods=["GET", "POST"])\n'
                "def recipient_access(token):",
            ),
        ],
        "tests.test_week2_integration.Week2SecurityIntegrationTests.test_recipient_rate_budget_shared_across_tokens_and_methods",
        "recipient route no longer rate limited",
    ),
    (
        "L4",
        [("audit.py", "ALERT_THRESHOLD = 5", "ALERT_THRESHOLD = 6")],
        "tests.test_alerts.ThresholdAndWindowTests.test_fourth_failure_is_quiet_and_the_fifth_raises_one_global_alert",
        "fifth failure no longer raises an alert",
    ),
    (
        "L5",
        [
            (
                "app.py",
                'link = find_link_by_token(db, token)\n\n    if link is None:',
                'link = find_link_by_token(db, token)\n\n    if False:',
            ),
        ],
        "tests.test_recipient_access.TestRecipientAccess.test_unknown_token",
        "unknown recipient token is not rejected by its guard",
    ),
]

BASELINE_TESTS = [
    mutant[2] for mutant in MUTANTS
]


def copy_sources(destination):
    patterns = ("*.py", "schema.sql", "tests/**/*.py", "templates/**/*.html", "static/**/*")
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

    with tempfile.TemporaryDirectory(prefix="sdd-attack2-mutations-") as directory:
        root = Path(directory)
        baseline = root / "baseline"
        baseline.mkdir()
        copy_sources(baseline)
        print("Baseline (focused secure tests):")
        for selector in BASELINE_TESTS:
            result = run_test(baseline, selector)
            print("  %s: %s" % (selector.rsplit(".", 1)[-1],
                                "PASS" if result.returncode == 0 else "FAIL"))
            if result.returncode != 0:
                print("Baseline must pass before mutation results are meaningful.")
                return 2

        print("\nMutants (each must be caught):")
        survivors = []
        rows = []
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
            "# Attack 2 mutation results",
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
