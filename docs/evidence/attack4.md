# Attack 4 - Malicious Upload Validation

## Project and scope

Secure Document Drop — CS-353 Information Security, Group 08.

Only harmless synthetic bytes were used. No executable was run and no live or
user data was used. The secure upload route and the disposable comparison copy
were exercised with Flask test clients; no server listener or browser session
was started in this run.

## Tested revision and setup

- Base revision: `83c1876`.
- Working branch: `p2/w3-evidence-attack4`.
- Tested branch commit: `50c4b9e` (focused tests and mutations ran against the
  same code; the full-suite run preceded only the final test-output redaction).
- Python: repository `.venv` on Windows.
- Secure route tests use a temporary SQLite database, upload directory,
  synthetic document key, and synthetic authenticated owner.
- The vulnerable comparison uses a fresh temporary copy of `vulnerable_app`,
  its own generated keys, database, upload directory, and demo session cookie.
  The only bypass is a process-local replacement for that copy's
  `app.validate_upload`; the application route, encryption, random storage
  names, database writes, and audit logging remain active.

## Secure application observations

Command:

```powershell
.\.venv\Scripts\python.exe -W error::DeprecationWarning -m unittest tests.attacks.test_attack4_validation -v
```

Observed result in the final focused run: **6 tests passed, 0 failures,
15.362 seconds**.

Full-suite verification on this branch, before the final test-output-only
redaction of random stored-name values:

```text
pip check: No broken requirements found.
unittest: Ran 558 tests in 417.727s — OK (skipped=1).
PowerShell measured test-command elapsed time: 421.147 seconds.
```

The one skipped test is the pre-existing optional OCR check.

The secure upload route rejected the following with HTTP 400 and no call to
`save_encrypted`, document row, `UPLOAD` audit row, or stored file:

| Fixture | Observed rejection |
|---|---|
| PNG bytes named `script.exe` | Unsupported extension |
| PNG bytes named `mismatch.jpg` | Content does not match extension |
| PNG larger than 5 MiB | File too large |
| Empty `empty.png` | File is empty |
| Corrupt PNG-signature bytes | Corrupt or invalid image |
| `../../evil.png` | Invalid file name |
| `no_extension` | File type not allowed |
| `trailing.png.` | File type not allowed |

A 300-character PNG filename passes `validate_upload` by itself, but the
application route rejects it with HTTP 400 before storage. Its companion valid
PNG upload succeeds, confirming the intended route-level length check.

### Observed Windows filename behavior

These are actual results from the Windows test environment; the implementation
was not changed to force a different outcome:

- `sample.php.png`, `tax.return.png`, `PHOTO.PNG`, `CON.png`, `C:foo.png`, and
  `trailing-space.png ` were accepted when paired with valid PNG data.
- Each accepted file was stored under a random 32-hex-character `.bin` name,
  and decrypting that stored file reproduced the exact synthetic PNG bytes.
  The submitted filename is metadata, not the storage path. Multi-dot names
  such as `sample.php.png` remain accepted by design.
- The direct validator rejects a filename containing NUL.
- The direct validator rejects the raw Windows-looking name `..\\..\\evil.png`.
  When sent through the Windows multipart test client, the route instead
  received/persisted metadata `....evil.png` and returned HTTP 302. It still
  wrote only to a random `.bin` path and decrypted to the supplied PNG bytes.
  This is a framework/multipart representation difference, not evidence that
  the submitted path selected a filesystem path. Do not claim every
  traversal-looking multipart name is rejected.

No real storage-path traversal was observed. This does not establish that every
multipart parser, browser, or deployment handles filename quoting identically.

## Isolated one-control-removed comparison

Command:

```powershell
.\.venv\Scripts\python.exe -W error::DeprecationWarning -m unittest tests.attacks.test_attack4_validation.DisposableDemoComparisonTests -v
```

Observed output included:

```text
{"encrypted_storage_decrypts_to_fixture": true, "invalid_upload_status": 302, "login_status": 302, "mime": "image/png", "original_name": "sample.exe", "stored_name_is_random_bin": true, "upload_events": 1}
```

With only upload validation bypassed, harmless invalid-format bytes named
`sample.exe` were accepted with HTTP 302. They were encrypted under a random
`.bin` name, decrypted back to the same fixture bytes, and generated one upload
audit event. This comparison does not imply code execution or claim that the
secure application accepts the fixture.

## Mutation evidence

Command:

```powershell
.\.venv\Scripts\python.exe -W error::DeprecationWarning tests\attacks\mutation_w3_attack4.py
```

Observed result: both unmodified baselines passed; all **7 of 7** temporary
mutants were caught; **Survivors: none**. Mutants covered extension
allow-listing, empty and oversized files, traversal-looking names, corrupt
image parsing, content/extension consistency, and the route filename-length
limit.

## Requirement-to-evidence mapping

| Requirement | Evidence |
|---|---|
| Reject invalid extension, mismatch, oversized, empty, corrupt uploads | `test_invalid_uploads_are_rejected_without_storage_or_database_rows` |
| Rejection leaves no stored file or database/audit side effect | Same test; `save_encrypted` spy call count is asserted as zero |
| Path-looking, double-extension, and Windows-specific filenames are observed | `test_windows_backslash_path_looking_name_cannot_choose_storage_path` and `test_windows_special_and_double_extension_names_are_metadata_only` |
| Filename-size route guard | `test_filename_length_is_rejected_before_storage` |
| Demonstrate consequence of removing only validation | `DisposableDemoComparisonTests.test_bypassing_only_validate_upload_accepts_invalid_bytes_but_keeps_encryption` |
| Regression checks for important validation controls | `tests/attacks/mutation_w3_attack4.py` |

## Threat review and limits

STRIDE abuse cases considered:

- **Tampering:** mismatched, corrupt, and malformed bytes are rejected before
  storage. Post-storage ciphertext tampering is covered by separate crypto tests.
- **Denial of service:** the 5 MiB limit is tested; concurrent/parser-resource
  exhaustion is not covered here.
- **Elevation of privilege:** the fixture uploads as a synthetic authenticated
  owner. Guest-upload authorization is covered elsewhere, not by this module.
- **Repudiation:** accepted comparison uploads create an audit row; audit
  integrity and retention are outside this upload test.
- **Information disclosure:** accepted files are encrypted under random names;
  no post-upload disclosure attack is part of this test.
- **Spoofing:** no identity spoofing or real credential test was performed.
- **Path traversal:** forward slashes are rejected by the validator; the
  Windows backslash multipart behavior is recorded above. Random storage names
  prevented the submitted name from selecting a filesystem path in these tests.
- **Injection/execution:** only harmless bytes were submitted; no executable
  payload was run. This is not a general code-execution assessment.
- **Race/replay and inherited environment:** not exercised in this module.
  Existing vulnerable-runner isolation tests are separate.

Relevant OWASP Top 10 (2021) context: A01 Broken Access Control (path-looking
names and storage-path separation), A04 Insecure Design (upload resource cap),
A08 Software and Data Integrity Failures (format/content parsing), and A09
Security Logging and Monitoring Failures (upload audit event). These narrow
tests do not assess the full OWASP categories.

This evidence is limited to tested paths and the local Python/Windows test
stack. It is not a claim that the service is fully secure.

## Screenshots to capture manually

No PNG files were generated. Capture the real PowerShell test output yourself:

1. `attack4-secure.png`: run
   `.\.venv\Scripts\python.exe -W error::DeprecationWarning -m unittest tests.attacks.test_attack4_validation.SecureUploadEvidenceTests -v`.
   Capture the command, secure test names, observed filename lines, and final
   `OK`.
2. `attack4-vulnerable.png`: run
   `.\.venv\Scripts\python.exe -W error::DeprecationWarning -m unittest tests.attacks.test_attack4_validation.DisposableDemoComparisonTests -v`.
   Capture the actual JSON observation and final `OK`.

These commands use test clients, not the required `127.0.0.1:5000` and
`127.0.0.1:5001` live-server setup. Do not represent these terminal screenshots
as live-browser or port-isolation evidence.
