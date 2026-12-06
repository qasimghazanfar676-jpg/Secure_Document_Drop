# Week 1 Independent Verification (Person 2)

- Verified commit: `36a12d8`
- Date (UTC): 2026-12-06 18:10
- Python 3.14.2, pypdf 7.2.0
- Method: `python tests/verify_week1_p2.py` drives the real Flask app with the test client in a
  throw-away environment (new SECRET_KEY, new DOC_KEY, new SQLite database, new upload and temp folders).
- No keys, passwords, cookies or personal documents appear in this record. Synthetic documents only.

**Outcome: COMPLETE** - 45 passed, 0 failed, 0 skipped.
Unit test suite: Ran 107 tests in 35.014s.

| Area | Check | Result |
|---|---|---|
| setup | big test image exceeds 500 KB spool threshold (2377 KB) | PASS |
| upload | valid PNG/PDF/JPEG/large PNG uploads accepted (302,302,302,302,302) | PASS |
| upload | all five uploaded documents have a database record (5 of 5) | PASS |
| filenames | stored names are 32 hex chars + .bin | PASS |
| filenames | stored names are unique (5 documents) | PASS |
| filenames | original filenames never used on disk | PASS |
| filenames | upload folder holds exactly one file per document and nothing else (5 files / 5 records) | PASS |
| encryption | each of the 5 stored files = original size + 28 bytes (12 nonce + 16 tag) | PASS |
| encryption | marker text absent from every stored file | PASS |
| encryption | no sampled plaintext appears in any of the 5 stored files (first 48 bytes, last 48 bytes and up to 200 evenly spaced 32-byte windows each) | PASS |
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
| xss | hostile filename (HTML characters, no slash) is accepted: upload succeeds (HTTP 302) | PASS |
| xss | original filename is preserved exactly in the database | PASS |
| xss | dashboard contains no raw HTML from the filename | PASS |
| xss | dashboard contains the escaped filename | PASS |
| session | preview blocked after logout | PASS |
| git | sensitive files are not tracked (.env, *.db, uploads/, instance/, .venv/, caches) (61 tracked files examined) | PASS |
| git | no sensitive file was ever added in any commit reachable from any ref (67 distinct paths examined) | PASS |
| git | .gitignore covers sensitive paths (root and vulnerable_app/) | PASS |
| git | known local key values appear in no commit reachable from any ref (2 value(s) checked; targeted check of these values only, not a general secret scan) | PASS |
| git | no 64-hex key literal in tracked text files (pattern check) (52 files scanned) | PASS |
| unit-tests | full unittest suite passes (Ran 107 tests in 35.014s) | PASS |

## Written confirmation (Person 2)

I ran `tests/verify_week1_p2.py` on commit `36a12d8` in a clean environment with my own
keys, database and upload folder. Every check above ran and passed; none failed and none was skipped.
On that basis I confirm Week 1 verification for the items listed: random encrypted filenames,
encryption at rest, no plaintext files left on disk after upload or preview, owner isolation, tamper
handling, rejected malicious uploads, escaped hostile filenames, preview headers, logout, and the
targeted Git checks described below. The limits below still apply.

This confirmation is valid only for the commit named above.

## Limits of this verification

- Uses the Flask test client, not a real browser or network connection.
- Multipart uploads above about 500 KB are spooled to a temporary file by the web framework while the
  request is processed; this check confirms no spool file remains afterwards, not that none exists during.
- Tamper tests cover single-file modification, truncation, swapping and deletion, not every failure mode.
- The encryption comparison samples each original file (first 48 bytes, last 48 bytes and up to 200
  evenly spaced 32-byte windows); it is not a full statistical analysis of the ciphertext.
- The Git checks are targeted: they look for specific sensitive file names, the key values in the local
  `.env`, and 64-hex literals in tracked text files. They do not prove that no secret of any kind exists,
  and they do not cover stashes, unreachable objects or other people's local keys.
- Not a production security audit.
