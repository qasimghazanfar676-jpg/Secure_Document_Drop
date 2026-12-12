"""Person 2 independent Week 1 verification (W1-T7 gate).

Run from the project root:

    python tests\\verify_week1_p2.py
    python tests\\verify_week1_p2.py --report docs\\evidence\\week1_p2_verification_rev2.md --confirm

It builds a throw-away environment (its own SECRET_KEY, DOC_KEY, SQLite database,
upload folder and temp folder), drives the real Flask application with the test
client and checks the Week 1 requirements from the Technical Workplan:

  * random encrypted filenames          * owner isolation
  * tamper handling                     * no plaintext files on disk
  * rejected malicious uploads          * escaped output of hostile filenames
  * sensitive files and known local keys not in Git (a targeted check, see the report)

Options:
  --report PATH   where to write the Markdown report. Default: a new file in the system
                  temp folder, so a re-run never overwrites evidence you already submitted.
  --confirm       add the written confirmation to the report. It is added only when every
                  check passed and none was skipped; otherwise the report says it was withheld.

Outcome: COMPLETE (exit code 0) only if every check ran and passed. A failed OR skipped
check gives a non-zero exit code, because a check that did not run proves nothing.
Your real .env, database and uploads/ folder are never touched, and keys are never printed.
"""

import argparse
import gc
import io
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

REAL_TEMP = tempfile.gettempdir()  # remembered before we redirect tempfile below

# ---------------------------------------------------------------- sandbox ---
WORK = Path(tempfile.mkdtemp(prefix="sdd_p2_verify_"))
UPLOADS = WORK / "uploads"
TMP = WORK / "tmp"
UPLOADS.mkdir()
TMP.mkdir()
tempfile.tempdir = str(TMP)  # multipart spool files land here, so we can inspect them

os.environ["SECRET_KEY"] = secrets.token_hex(32)
os.environ["DOC_KEY"] = secrets.token_hex(32)
os.environ["DATABASE_PATH"] = str(WORK / "app.db")
os.environ["UPLOAD_DIR"] = str(UPLOADS)
os.environ["TMPDIR"] = str(TMP)

from PIL import Image  # noqa: E402
from PIL.PngImagePlugin import PngInfo  # noqa: E402

import app as app_module  # noqa: E402
from tests.csrf_client import csrf_client
from db import get_db, init_db  # noqa: E402

app = app_module.app
app.config["TESTING"] = False  # exercise the real error handlers
app.config["PROPAGATE_EXCEPTIONS"] = False

RESULTS = []  # (area, check, ok, detail)   ok: True / False / None (skipped)


def check(area, name, ok, detail=""):
    RESULTS.append((area, name, bool(ok), detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {area}: {name}" + (f"  ({detail})" if detail else ""))
    return bool(ok)


def skip(area, name, why):
    RESULTS.append((area, name, None, why))
    print(f"[SKIP] {area}: {name}  ({why})")


# ----------------------------------------------------------------- samples ---
MARKER = "P2VERIFY-" + secrets.token_hex(8)


def png_with_marker(size=(60, 40), noise=False):
    info = PngInfo()
    info.add_text("Comment", MARKER)
    img = Image.new("RGB", size, "navy")
    if noise:
        img = Image.frombytes("RGB", size, os.urandom(size[0] * size[1] * 3))
    buf = io.BytesIO()
    img.save(buf, "PNG", pnginfo=info)
    return buf.getvalue()


def pdf_with_marker():
    buf = io.BytesIO()
    Image.new("RGB", (80, 80), "white").save(buf, "PDF", title=MARKER)
    return buf.getvalue()


def jpeg_bytes():
    buf = io.BytesIO()
    Image.new("RGB", (50, 50), "green").save(buf, "JPEG")
    return buf.getvalue()


# ---------------------------------------------------------------- helpers ---
def new_client():
    return csrf_client(app)


def register_login(client, username, password="Verify-pass-123"):
    client.post("/register", data={"username": username, "password": password,
                                   "confirm_password": password})
    return client.post("/login", data={"username": username, "password": password})


def upload(client, name, data):
    """POST a file with a hand-built multipart body.

    The Flask test client would otherwise spool large request bodies to its own temp file and keep it
    alive with the response object, which would be mistaken for an application leak. A plain bytes body
    means any temp file that appears in our temp folder was created by the application's request parsing.
    """
    boundary = "----p2verify" + secrets.token_hex(8)
    head = (f'--{boundary}\r\nContent-Disposition: form-data; name="document"; '
            f'filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n').encode("utf-8")
    body = head + data + f"\r\n--{boundary}--\r\n".encode()
    return client.post("/upload", data=body, content_type=f"multipart/form-data; boundary={boundary}")


def doc_rows():
    with app.app_context():
        return [dict(r) for r in get_db().execute(
            "SELECT id, owner_id, original_name, stored_name, mime, size_bytes FROM documents ORDER BY id")]


def stored_files():
    return sorted(p.name for p in UPLOADS.iterdir())


UNREADABLE = set()  # files we could not open (for example held open by another process)


def file_has(path, needle):
    try:
        return needle in Path(path).read_bytes()
    except FileNotFoundError:
        return False
    except OSError:
        UNREADABLE.add(str(path))
        return False


def open_temp_handles():
    """Linux only: open file handles that point into our temp folder (POSIX hides unlinked temp files)."""
    fd_dir = Path("/proc/self/fd")
    found = []
    if fd_dir.is_dir():
        for fd in fd_dir.iterdir():
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if str(TMP) in target:
                found.append(target)
    return found


def sample_windows(plain):
    """First 48 bytes, last 48 bytes and up to 200 evenly spaced 32-byte windows of a file."""
    parts = [plain[:48], plain[-48:]]
    if len(plain) > 96:
        step = max(1, (len(plain) - 32) // 200)
        parts += [plain[i:i + 32] for i in range(0, len(plain) - 32, step)][:200]
    return parts


# ----------------------------------------------------------------- git ------
def git(*args):
    """Run git. Returns (returncode, stdout, stderr); returncode is None if git cannot be started."""
    try:
        out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=120)
        return out.returncode, out.stdout.strip(), out.stderr.strip()
    except (OSError, subprocess.SubprocessError):
        return None, "", ""


def git_lines(*args):
    """Return (lines, None) on success or (None, error text). A failed command is never an empty result."""
    rc, out, err = git(*args)
    if rc != 0:
        return None, f"`git {' '.join(args[:3])}` failed (exit {rc})"
    return out.splitlines(), None


SENSITIVE = re.compile(r"(^|/)\.env$|\.db$|(^|/)uploads/|(^|/)instance/|(^|/)\.venv/|__pycache__|\.pyc$")


def git_checks():
    rc, out, _ = git("rev-parse", "--is-inside-work-tree")
    if rc is None:
        for n in ("sensitive files are not tracked", "no sensitive file was ever added in any commit",
                  ".gitignore covers sensitive paths", "known local key values not in any commit",
                  "no 64-hex key literal in tracked text files"):
            skip("git", n, "git is not installed or cannot be started")
        return
    if rc != 0 or out != "true":
        for n in ("sensitive files are not tracked", "no sensitive file was ever added in any commit",
                  ".gitignore covers sensitive paths", "known local key values not in any commit",
                  "no 64-hex key literal in tracked text files"):
            skip("git", n, "this folder is not a Git repository")
        return

    tracked, err = git_lines("ls-files")
    if tracked is None:
        check("git", "sensitive files are not tracked", False, err)
    else:
        bad = [f for f in tracked if SENSITIVE.search(f)]
        check("git", "sensitive files are not tracked (.env, *.db, uploads/, instance/, .venv/, caches)",
              not bad, ", ".join(bad) if bad else f"{len(tracked)} tracked files examined")

    shallow_rc, shallow, _ = git("rev-parse", "--is-shallow-repository")
    if shallow_rc == 0 and shallow == "true":
        skip("git", "no sensitive file was ever added in any commit", "shallow clone: history is incomplete")
    else:
        added, err = git_lines("log", "--all", "--diff-filter=A", "--name-only", "--pretty=format:")
        if added is None:
            check("git", "no sensitive file was ever added in any commit", False, err)
        else:
            bad = sorted({f for f in added if SENSITIVE.search(f)})
            check("git", "no sensitive file was ever added in any commit reachable from any ref", not bad,
                  ", ".join(bad) if bad else f"{len(set(added))} distinct paths examined")

    problems, not_ignored = [], []
    for path in (".env", "uploads/x.bin", "instance/app.db", ".venv/x",
                 "vulnerable_app/.env", "vulnerable_app/instance/vulnerable.db", "vulnerable_app/uploads/x.bin"):
        rc, _, _ = git("check-ignore", "-q", path)
        if rc == 1:
            not_ignored.append(path)
        elif rc != 0:
            problems.append(path)
    check("git", ".gitignore covers sensitive paths (root and vulnerable_app/)", not not_ignored and not problems,
          ("not ignored: " + ", ".join(not_ignored) if not_ignored else "")
          + ("; check-ignore failed for: " + ", ".join(problems) if problems else ""))

    env_file = ROOT / ".env"
    if not env_file.exists():
        skip("git", "known local key values not in any commit", "no .env in this folder to take values from")
    else:
        values = []
        for line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            if "=" in line and not line.strip().startswith("#"):
                v = line.split("=", 1)[1].strip().strip("'\"")
                if len(v) >= 24:
                    values.append(v)
        found, errors = 0, 0
        for v in values:
            rc, out, _ = git("log", "--all", "--oneline", f"-S{v}")
            if rc != 0:
                errors += 1
            elif out:
                found += 1
        ok = bool(values) and not found and not errors
        detail = (f"{len(values)} value(s) checked; targeted check of these values only, "
                  "not a general secret scan")
        if not values:
            detail = "no long values found in .env, nothing to check"
        if errors:
            detail = f"git failed for {errors} value(s); " + detail
        if found:
            detail = f"{found} value(s) FOUND in history; " + detail
        check("git", "known local key values appear in no commit reachable from any ref", ok, detail)

    if tracked is None:
        check("git", "no 64-hex key literal in tracked text files", False, "tracked file list unavailable")
    else:
        hits, unread, scanned = [], 0, 0
        for f in tracked:
            p = ROOT / f
            if p.suffix in {".py", ".md", ".txt", ".html", ".sql", ".example", ".css"} or p.name == ".env.example":
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    unread += 1
                    continue
                scanned += 1
                if re.search(r"(?<![0-9A-Za-z])[0-9a-fA-F]{64}(?![0-9A-Za-z])", text):
                    hits.append(f)
        check("git", "no 64-hex key literal in tracked text files (pattern check)", not hits and not unread,
              (", ".join(hits) if hits else f"{scanned} files scanned")
              + (f"; {unread} tracked files unreadable" if unread else ""))

    _, tags, _ = git("tag")
    _, commit, _ = git("rev-parse", "--short", "HEAD")
    st_lines, _ = git_lines("status", "--porcelain")
    print(f"[INFO] commit {commit or 'unknown'}; tags: {tags or 'none'}; "
          f"uncommitted entries: {len(st_lines) if st_lines is not None else 'unknown'}")


# ================================================================== checks ===
def main():
    with app.app_context():
        init_db()

    alice, bob, guest = new_client(), new_client(), new_client()
    register_login(alice, "alice_verify")
    register_login(bob, "bob_verify")

    png, pdf, jpg = png_with_marker(), pdf_with_marker(), jpeg_bytes()
    bob_png = png_with_marker((70, 30))
    big = png_with_marker(size=(900, 900), noise=True)       # about 2.4 MB: forces disk spooling
    check("setup", "big test image exceeds 500 KB spool threshold", len(big) > 600_000, f"{len(big)//1024} KB")

    before_tmp = set(os.listdir(TMP))
    r1 = upload(alice, "alice_secret_report.png", png)
    r2 = upload(alice, "alice_contract.pdf", pdf)
    r3 = upload(alice, "alice_photo.jpeg", jpg)
    r4 = upload(alice, "alice_big_scan.png", big)
    r5 = upload(bob, "bob_private_note.png", bob_png)
    check("upload", "valid PNG/PDF/JPEG/large PNG uploads accepted",
          all(r.status_code == 302 for r in (r1, r2, r3, r4, r5)),
          ",".join(str(r.status_code) for r in (r1, r2, r3, r4, r5)))

    docs = doc_rows()
    by_name = {d["original_name"]: d for d in docs}
    five = {"alice_secret_report.png": png, "alice_contract.pdf": pdf, "alice_photo.jpeg": jpg,
            "alice_big_scan.png": big, "bob_private_note.png": bob_png}
    check("upload", "all five uploaded documents have a database record", all(n in by_name for n in five),
          f"{sum(n in by_name for n in five)} of 5")
    alice_docs = [d for d in docs if d["original_name"].startswith("alice_")]
    a_png = by_name["alice_secret_report.png"]
    a_pdf = by_name["alice_contract.pdf"]
    a_big = by_name["alice_big_scan.png"]
    b_png = by_name["bob_private_note.png"]

    # ---- 1. random encrypted filenames ---------------------------------
    names = [d["stored_name"] for d in docs]
    check("filenames", "stored names are 32 hex chars + .bin",
          all(re.fullmatch(r"[0-9a-f]{32}\.bin", n) for n in names))
    check("filenames", "stored names are unique", len(set(names)) == len(names), f"{len(names)} documents")
    check("filenames", "original filenames never used on disk",
          not any("alice" in f or "bob" in f or "report" in f for f in stored_files()))
    check("filenames", "upload folder holds exactly one file per document and nothing else",
          stored_files() == sorted(names), f"{len(stored_files())} files / {len(names)} records")

    # ---- 2. encrypted at rest (all five documents) -----------------------
    size_ok = [n for n, p in five.items() if (UPLOADS / by_name[n]["stored_name"]).stat().st_size != len(p) + 28]
    check("encryption", "each of the 5 stored files = original size + 28 bytes (12 nonce + 16 tag)",
          not size_ok, ", ".join(size_ok))
    check("encryption", "marker text absent from every stored file",
          not any(file_has(UPLOADS / n, MARKER.encode()) for n in names))
    leaked = []
    for n, p in five.items():
        stored = (UPLOADS / by_name[n]["stored_name"]).read_bytes()
        if stored[12:-16] == p or any(w in stored for w in sample_windows(p)):
            leaked.append(n)
    check("encryption", "no sampled plaintext appears in any of the 5 stored files "
          "(first 48 bytes, last 48 bytes and up to 200 evenly spaced 32-byte windows each)",
          not leaked, ", ".join(leaked))

    # module-level swap test (the app's size check could mask a missing AAD, so test the module directly)
    import crypto_store
    n1, n2 = crypto_store.save_encrypted(b"module-test-one " * 8), crypto_store.save_encrypted(b"module-test-two " * 8)
    (UPLOADS / n1).write_bytes((UPLOADS / n2).read_bytes())
    try:
        crypto_store.load_decrypted(n1)
        swapped_rejected = False
    except crypto_store.TamperedFileError:
        swapped_rejected = True
    check("encryption", "crypto_store rejects a file swapped under another stored name (AAD)", swapped_rejected)
    crypto_store.delete_file(n1)
    crypto_store.delete_file(n2)

    # ---- 3. no plaintext on disk --------------------------------------
    # Framework spool files for large uploads can be deleted a moment after the request
    # (Windows delays deletion while antivirus or the OS still holds a handle). So: look,
    # record what each file is, then wait up to 5 s for it to disappear before judging.
    def tmp_new():
        return sorted(set(os.listdir(TMP)) - before_tmp) + [f"(open handle) {h}" for h in open_temp_handles()]

    gc.collect()
    seen = {}
    for name in tmp_new():
        fp = TMP / name
        try:
            size = fp.stat().st_size
        except OSError:
            size = -1
        UNREADABLE.discard(str(fp))
        has = file_has(fp, MARKER.encode())
        seen[name] = (size, "unknown (file is locked)" if str(fp) in UNREADABLE else has)
    t0 = time.monotonic()
    while tmp_new() and time.monotonic() - t0 < 5.0:
        time.sleep(0.2)
        gc.collect()
    persistent = tmp_new()
    for name, (size, has_marker) in seen.items():
        print(f"[INFO] temp file seen right after upload: {name[:12]}... {size} bytes, "
              f"contains upload plaintext: {has_marker}, "
              f"{'STILL PRESENT' if name in persistent else 'removed after %.1f s' % (time.monotonic() - t0)}")
    if persistent:
        check("no-plaintext", "no multipart spool/temp files remain after uploads", False,
              f"{len(persistent)} still present after 5 s")
    elif seen:
        check("no-plaintext", "no multipart spool/temp files remain after uploads", True,
              f"{len(seen)} temporary file(s) existed briefly and were deleted by the framework/OS within "
              f"{time.monotonic() - t0:.1f} s")
    else:
        check("no-plaintext", "no multipart spool/temp files remain after uploads", True, "none seen")
    hits = []
    for root in (UPLOADS, TMP, WORK):
        for p in root.rglob("*"):
            if p.is_file() and file_has(p, MARKER.encode()):
                hits.append(str(p))
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in {".git", ".venv", "__pycache__"}]
        for fn in filenames:
            fp = Path(dirpath) / fn
            if fn != Path(__file__).name and file_has(fp, MARKER.encode()):
                hits.append(str(fp))
    check("no-plaintext", "marker text found in no file under work dir, temp dir or project", not hits,
          f"{len(hits)} hits")
    in_scope = [u for u in UNREADABLE if str(WORK) in u]
    check("no-plaintext", "every file in the work, upload and temp folders was readable (absence is provable)",
          not in_scope, f"{len(in_scope)} unreadable" if in_scope else "")
    prev = alice.get(f"/document/{a_big['id']}/preview")
    after_preview = [p for p in list(TMP.rglob("*")) + list(UPLOADS.rglob("*"))
                     if p.is_file() and file_has(p, MARKER.encode())]
    check("no-plaintext", "preview serves bytes from memory (no plaintext file created)",
          prev.status_code == 200 and not after_preview and stored_files() == sorted(names))

    # ---- 4. owner isolation -------------------------------------------
    check("isolation", "owner can preview own PNG/PDF with exact original bytes",
          alice.get(f"/document/{a_png['id']}/preview").data == png
          and alice.get(f"/document/{a_pdf['id']}/preview").data == pdf)
    check("isolation", "Bob cannot preview Alice's documents (404)",
          all(bob.get(f"/document/{d['id']}/preview").status_code == 404 for d in alice_docs))
    check("isolation", "Alice cannot preview Bob's document (404)",
          alice.get(f"/document/{b_png['id']}/preview").status_code == 404)
    check("isolation", "non-existent document id gives 404", alice.get("/document/99999/preview").status_code == 404)
    body_a = alice.get("/dashboard").get_data(as_text=True)
    body_b = bob.get("/dashboard").get_data(as_text=True)
    check("isolation", "dashboards list only the owner's documents",
          "alice_secret_report.png" in body_a and "bob_private_note" not in body_a
          and "bob_private_note.png" in body_b and "alice_" not in body_b)
    g = guest.get(f"/document/{a_png['id']}/preview")
    check("isolation", "guest preview is redirected to login (not served)",
          g.status_code == 302 and "/login" in g.headers.get("Location", ""))
    g2 = upload(guest, "x.png", png)
    check("isolation", "guest upload is redirected to login", g2.status_code == 302 and len(doc_rows()) == len(docs))

    hdr = alice.get(f"/document/{a_png['id']}/preview").headers
    check("headers", "preview sends no-store, nosniff, DENY, no-referrer and a CSP",
          hdr.get("Cache-Control") == "no-store" and hdr.get("X-Content-Type-Options") == "nosniff"
          and hdr.get("X-Frame-Options") == "DENY" and hdr.get("Referrer-Policy") == "no-referrer"
          and "default-src 'none'" in hdr.get("Content-Security-Policy", ""))

    # ---- 5. tamper handling -------------------------------------------
    path = UPLOADS / a_png["stored_name"]
    original = path.read_bytes()
    leak_words = ("Traceback", "TamperedFileError", "InvalidTag", a_png["stored_name"], "ChaCha", "uploads", ".py")

    def preview_status():
        r = alice.get(f"/document/{a_png['id']}/preview")
        return r.status_code, r.get_data(as_text=True)

    def generic(code_body):
        code, body = code_body
        return code == 500 and not any(w in body for w in leak_words)

    flipped = bytearray(original)
    flipped[20] ^= 0x01
    path.write_bytes(bytes(flipped))
    check("tamper", "flipped ciphertext byte -> generic 500, no internals leaked", generic(preview_status()))
    flipped = bytearray(original)
    flipped[0] ^= 0x01
    path.write_bytes(bytes(flipped))
    check("tamper", "modified nonce -> generic 500", generic(preview_status()))
    path.write_bytes(original[: len(original) // 2])
    check("tamper", "truncated file -> generic 500", generic(preview_status()))
    path.write_bytes(b"")
    check("tamper", "empty file -> generic 500", generic(preview_status()))
    path.write_bytes((UPLOADS / b_png["stored_name"]).read_bytes())
    check("tamper", "file swapped with another valid encrypted file -> generic 500 (AAD)",
          generic(preview_status()))
    path.unlink()
    check("tamper", "missing file -> generic 500", generic(preview_status()))
    path.write_bytes(original)
    r = alice.get(f"/document/{a_png['id']}/preview")
    check("tamper", "restoring the original file makes preview work again with exact bytes",
          r.status_code == 200 and r.data == png)

    # ---- 6. malicious uploads (attack 4 dry run) -----------------------
    count_before, rows_before = len(stored_files()), len(doc_rows())
    attempts = {
        "fake exe named .jpg": ("evil.jpg", b"MZ\x90\x00 fake program"),
        "path traversal name": ("../../app.py", b"print('hacked')"),
        "traversal with image extension": ("../../x.png", png),
        "script named .pdf": ("note.pdf", b"<script>alert(1)</script>"),
        "PNG data named .pdf": ("sneaky.pdf", png),
        "double extension php": ("shell.php.jpg", b"<?php system($_GET['c']); ?>"),
    }
    statuses = {k: upload(alice, fn, d).status_code for k, (fn, d) in attempts.items()}
    check("malicious-upload", "all malicious uploads rejected with 400",
          all(s == 400 for s in statuses.values()), str(list(statuses.values())))
    check("malicious-upload", "nothing was saved: same file count and same database rows",
          len(stored_files()) == count_before and len(doc_rows()) == rows_before)
    too_big = upload(alice, "big.pdf", b"%PDF-1.4\n" + b"0" * (5 * 1024 * 1024 + 10))
    check("malicious-upload", "file over 5 MiB rejected", too_big.status_code in (400, 413))
    way_too_big = upload(alice, "huge.pdf", b"%PDF-1.4\n" + b"0" * (7 * 1024 * 1024))
    check("malicious-upload", "request over 6 MiB rejected with 413", way_too_big.status_code == 413)

    # ---- 6b. hostile filename without a slash: stored as given, escaped on output
    xss_name = "<img src=x onerror=alert(1)> & 'q'.png"
    raw_html = "<img src=x onerror=alert(1)>"
    escaped_html = "&lt;img src=x onerror=alert(1)&gt; &amp; &#39;q&#39;.png"
    xss = upload(alice, xss_name, png)
    xss_row = next((d for d in doc_rows() if d["original_name"] == xss_name), None)
    page = alice.get("/dashboard").get_data(as_text=True)
    check("xss", "hostile filename (HTML characters, no slash) is accepted: upload succeeds",
          xss.status_code == 302, f"HTTP {xss.status_code}")
    check("xss", "original filename is preserved exactly in the database", xss_row is not None)
    check("xss", "dashboard contains no raw HTML from the filename", raw_html not in page)
    check("xss", "dashboard contains the escaped filename", escaped_html in page)

    # ---- 7. logout ------------------------------------------------------
    alice.post("/logout")
    check("session", "preview blocked after logout",
          alice.get(f"/document/{a_png['id']}/preview").status_code == 302)

    # ---- 8. repository hygiene -------------------------------------------
    git_checks()

    # ---- 9. full unit-test suite ----------------------------------------
    run = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=ROOT,
                         capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    tail = run.stderr.strip().splitlines()
    ran = next((l for l in tail if l.startswith("Ran ")), "")
    check("unit-tests", "full unittest suite passes", run.returncode == 0 and bool(tail) and tail[-1] == "OK", ran)
    return ran


# ---------------------------------------------------------------- report ----
def summarise():
    passed = sum(1 for r in RESULTS if r[2] is True)
    failed = sum(1 for r in RESULTS if r[2] is False)
    skipped = sum(1 for r in RESULTS if r[2] is None)
    outcome = "FAILED" if failed else ("INCOMPLETE" if skipped else "COMPLETE")
    return passed, failed, skipped, outcome


def write_report(path, ran, confirm):
    passed, failed, skipped, outcome = summarise()
    _, commit, _ = git("rev-parse", "--short", "HEAD")
    import pypdf
    lines = [
        "# Week 1 Independent Verification (Person 2)",
        "",
        f"- Verified commit: `{commit or 'unknown'}`",
        f"- Date (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')}",
        f"- Python {sys.version.split()[0]}, pypdf {pypdf.__version__}",
        "- Method: `python tests/verify_week1_p2.py` drives the real Flask app with the test client in a",
        "  throw-away environment (new SECRET_KEY, new DOC_KEY, new SQLite database, new upload and temp folders).",
        "- No keys, passwords, cookies or personal documents appear in this record. Synthetic documents only.",
        "",
        f"**Outcome: {outcome}** - {passed} passed, {failed} failed, {skipped} skipped.",
        f"Unit test suite: {ran or 'not run'}.",
        "",
        "| Area | Check | Result |",
        "|---|---|---|",
    ]
    for area, name, ok, detail in RESULTS:
        res = "PASS" if ok is True else ("FAIL" if ok is False else "SKIP")
        lines.append(f"| {area} | {name}{' (' + detail + ')' if detail else ''} | {res} |")

    if confirm:
        lines += ["", "## Written confirmation (Person 2)", ""]
        if outcome == "COMPLETE":
            lines += [
                f"I ran `tests/verify_week1_p2.py` on commit `{commit or 'unknown'}` in a clean environment with my own",
                "keys, database and upload folder. Every check above ran and passed; none failed and none was skipped.",
                "On that basis I confirm Week 1 verification for the items listed: random encrypted filenames,",
                "encryption at rest, no plaintext files left on disk after upload or preview, owner isolation, tamper",
                "handling, rejected malicious uploads, escaped hostile filenames, preview headers, logout, and the",
                "targeted Git checks described below. The limits below still apply.",
                "",
                "This confirmation is valid only for the commit named above.",
            ]
        else:
            lines += [f"**Confirmation withheld: outcome is {outcome}.** A confirmation is only written when every "
                      "check ran and passed."]
    lines += [
        "",
        "## Limits of this verification",
        "",
        "- Uses the Flask test client, not a real browser or network connection.",
        "- Multipart uploads above about 500 KB are spooled to a temporary file by the web framework while the",
        "  request is processed; this check confirms no spool file remains afterwards, not that none exists during.",
        "- Tamper tests cover single-file modification, truncation, swapping and deletion, not every failure mode.",
        "- The encryption comparison samples each original file (first 48 bytes, last 48 bytes and up to 200",
        "  evenly spaced 32-byte windows); it is not a full statistical analysis of the ciphertext.",
        "- The Git checks are targeted: they look for specific sensitive file names, the key values in the local",
        "  `.env`, and 64-hex literals in tracked text files. They do not prove that no secret of any kind exists,",
        "  and they do not cover stashes, unreachable objects or other people's local keys.",
        "- Not a production security audit.",
        "",
    ]
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    return out


def parse_args():
    ap = argparse.ArgumentParser(description="Person 2 Week 1 verification")
    ap.add_argument("--report", help="path of the Markdown report to write "
                                     "(default: a new file in the system temp folder)")
    ap.add_argument("--confirm", action="store_true",
                    help="add the written confirmation (only if every check ran and passed)")
    return ap.parse_args()


if __name__ == "__main__":
    args = parse_args()
    ran_text = ""
    try:
        ran_text = main()
        passed, failed, skipped, outcome = summarise()
        print(f"\nSUMMARY: {passed} passed, {failed} failed, {skipped} skipped -> {outcome}")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        target = args.report or os.path.join(REAL_TEMP, f"week1_p2_verification_{stamp}.md")
        written = write_report(target, ran_text, args.confirm)
        print(f"Report written to {written}")
        if args.confirm and outcome != "COMPLETE":
            print("Confirmation WITHHELD: the outcome is not COMPLETE.")
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(0 if outcome == "COMPLETE" else 1)
