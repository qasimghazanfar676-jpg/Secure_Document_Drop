# Week 1 Independent Verification (Person 2)

- Verified commit: `34c16ef`
- Date (UTC): 2026-12-06 07:10
- Python 3.14.2, pypdf 7.2.0
- Method: `python tests/verify_week1_p2.py` drives the real Flask app with the test client in a
  throw-away environment (new SECRET_KEY, new DOC_KEY, new SQLite database, new upload and temp folders).
- No keys, passwords, cookies or personal documents appear in this record. Synthetic documents only.

**Result: 41 passed, 0 failed, 0 skipped.**
Unit test suite: Ran 93 tests in 10.094s.

| Area | Check | Result |
|---|---|---|
| setup | big test image exceeds 500 KB spool threshold (2376 KB) | PASS |
| upload | valid PNG/PDF/JPEG/large PNG uploads accepted (302,302,302,302,302) | PASS |
| filenames | stored names are 32 hex chars + .bin | PASS |
| filenames | stored names are unique (5 documents) | PASS |
| filenames | original filenames never used on disk | PASS |
| filenames | upload folder holds exactly one file per document and nothing else (5 files / 5 records) | PASS |
| encryption | file size = plaintext + 28 bytes (12 nonce + 16 tag) | PASS |
| encryption | marker text absent from every stored file | PASS |
| encryption | no 48-byte chunk of any original file appears in its stored file | PASS |
| encryption | crypto_store rejects a file swapped under another stored name (AAD) | PASS |
| no-plaintext | no multipart spool/temp files remain after uploads (none seen) | PASS |
| no-plaintext | marker text found in no file under work dir, temp dir or project (0 hits) | PASS |
| no-plaintext | every file in the work, upload and temp folders was readable (absence is provable) | PASS |
| no-plaintext | preview serves bytes from memory (no plaintext file created) | PASS |
| isolation | owner can preview own PNG/PDF with exact original bytes | PASS |
| isolation | Bob cannot preview Alice's documents (404) | PASS |
| isolation | Alice cannot preview Bob's document (404) | PASS |
| isolation | non-existent document id gives 404 | PASS |
| isolation | dashboards list only the owner's documents | PASS |
| isolation | guest preview is redirected to login (not served) | PASS |
| isolation | guest upload is redirected to login | PASS |
| headers | preview sends no-store, nosniff, DENY, no-referrer and a CSP | PASS |
| tamper | flipped ciphertext byte -> generic 500, no internals leaked | PASS |
| tamper | modified nonce -> generic 500 | PASS |
| tamper | truncated file -> generic 500 | PASS |
| tamper | empty file -> generic 500 | PASS |
| tamper | file swapped with another valid encrypted file -> generic 500 (AAD) | PASS |
| tamper | missing file -> generic 500 | PASS |
| tamper | restoring the original file makes preview work again with exact bytes | PASS |
| malicious-upload | all malicious uploads rejected with 400 ([400, 400, 400, 400, 400, 400]) | PASS |
| malicious-upload | nothing was saved: same file count and same database rows | PASS |
| malicious-upload | file over 5 MiB rejected | PASS |
| malicious-upload | request over 6 MiB rejected with 413 | PASS |
| malicious-upload | script tag in filename is HTML-escaped on the dashboard | PASS |
| session | preview blocked after logout | PASS |
| git | no sensitive files tracked (.env, *.db, uploads, instance, .venv, caches) | PASS |
| git | no sensitive file was ever added in any branch's history | PASS |
| git | .gitignore covers .env, uploads/, instance/, .venv/ | PASS |
| git | your local key values never appear in any commit (2 values checked) | PASS |
| git | no 64-character hex key literal in any tracked file | PASS |
| unit-tests | full unittest suite passes (Ran 93 tests in 10.094s) | PASS |

## Written confirmation (Person 2)

I ran `tests/verify_week1_p2.py` on commit `34c16ef` in a clean environment with my own
keys, database and upload folder. All checks above passed and none failed. On that basis I confirm
Week 1 verification for the items listed: random encrypted filenames, encryption at rest, no plaintext
files on disk after upload or preview, owner isolation, tamper handling, rejected malicious uploads,
preview headers, logout, and no secrets in Git. The limits listed below still apply.

This confirmation is valid only for the commit named above.

## Limits of this verification

- Uses the Flask test client, not a real browser or network connection.
- Multipart uploads above about 500 KB are spooled to a temporary file by the web framework while the
  request is processed; this check confirms no spool file remains afterwards, not that none exists during.
- Tamper tests cover single-file modification, truncation, swapping and deletion, not every failure mode.
- Not a production security audit.
