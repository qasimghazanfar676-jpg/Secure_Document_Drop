# Week 1 Verification Record

## Project Information

- Project: Secure Document Drop
- University: NUST
- School: SEECS
- Course: CS-353 Information Security
- Group: 08
- Historical application baseline: 51ae4a6
- Final integrated application baseline: 135157f

This document consolidates developer-reported terminal and browser verification results. It is not a raw automated test transcript.

No actual encryption keys, personal documents, password hashes or complete session cookies are included.

## Historical Verification Results

| Verification | Recorded Result | Scope |
|---|---|---|
| W1-T2 database schema | Four tables and 33 columns verified | Local development |
| W1-T2 database connections and foreign keys | PASS | Local development |
| W1-T3 interface checks | 13/13 PASS | Consolidated UI checks |
| W1-T4 authentication | 14/14 PASS | Post-merge regression |
| Person 2 independent security tests | 84/84 PASS in 1.811 seconds | Review worktree |
| Person 2 merged security modules | 84/84 PASS in 1.767 seconds | Main after PR #1 |
| Authentication after partner integration | 14/14 PASS | Main after PR #1 |
| W1-T5 functional and security testing | 12 pre-regression categories passed | Local development |
| W1-T5 storage consistency | Four documents, four encrypted files and four audit events | Local test data |
| W1-T5 post-merge regression | 84/84 PASS in 1.703 seconds | Main after PR #5 |
| W1-T6 preview security tests | 59/59 PASS | Before CSP correction |
| W1-T6 preview regression tests | 59/59 PASS | After CSP correction |
| W1-T6 existing unit tests | 84/84 PASS in 1.599 seconds | After CSP correction |
| W1-T6 browser verification | PASS | Merged main |
| W1-T7 fresh-clone unit tests | 84/84 PASS in 1.557 seconds | Independent environment |
| W1-T7 fresh-clone end-to-end checks | 19/19 PASS | Independent environment |
| W1-T7 dependency compatibility | No broken requirements | Fresh clone |
| W1-T7 repository verification | PASS | Fresh clone |

## Upload Security Verification

| Security Scenario | Result |
|---|---|
| Valid PNG accepted | PASS |
| Valid JPEG accepted | PASS |
| Valid PDF accepted | PASS |
| Unsupported file extension rejected | PASS |
| Fake PDF rejected | PASS |
| 5 MiB file restriction | PASS |
| 6 MiB request restriction | PASS |
| Guest GET upload blocked | PASS |
| Guest POST upload blocked | PASS |
| Random encrypted filenames | PASS |
| Authenticated encryption | PASS |
| Database metadata insertion | PASS |
| Upload audit logging | PASS |
| Owner-specific listing | PASS |
| Bidirectional document isolation | PASS |
| Database rollback after simulated failure | PASS |
| Encrypted file cleanup | PASS |
| Filename HTML escaping | PASS |

## Storage Consistency Verification

Recorded test data:

- Document records: 4
- Encrypted storage files: 4
- Corresponding upload audit events: 4
- Missing encrypted files: 0
- Orphaned encrypted files: 0
- Documents passing encryption checks: 4

The encrypted document size was verified to be 28 bytes larger than the original document size.

The original document filenames were not used as storage paths.

## Preview Security Verification

| Security Scenario | Result |
|---|---|
| PNG preview | PASS |
| JPEG preview | PASS |
| PDF preview | PASS |
| Exact original bytes recovered | PASS |
| Correct MIME type | PASS |
| Inline content disposition | PASS |
| Cache-Control no-store | PASS |
| MIME sniffing disabled | PASS |
| Frame embedding blocked | PASS |
| CSP sandbox present | PASS |
| Referrer policy | PASS |
| Guest preview blocked | PASS |
| Cross-user preview blocked | PASS |
| Reverse ownership test | PASS |
| Nonexistent document handling | PASS |
| Tampered file handling | PASS |
| Missing file handling | PASS |
| PDF revalidation failure handling | PASS |
| Encrypted storage unchanged | PASS |
| Preview blocked after logout | PASS |
| Styled generic unauthorized 404 page | PASS |

The consolidated preview test contained 59 checks.

All 59 checks passed again after the Content Security Policy correction.

## Fresh-Clone Verification

A separate repository clone was initialized at commit 51ae4a6.

Independent configuration included:

- Fresh Python virtual environment.
- Dependencies installed from requirements.txt.
- New environment keys.
- New SQLite database.
- Independent encrypted document storage.

### Recorded Results

```text
Existing security unit tests: 84/84 PASS
End-to-end application checks: 19/19 PASS
Failed checks: 0
Dependency compatibility: PASS
```

### End-to-End Coverage

- Public home page.
- Guest dashboard restriction.
- Guest upload restriction.
- User registration.
- User authentication.
- Secure document upload.
- Database metadata.
- Audit record creation.
- Encrypted storage.
- Encryption overhead.
- Document listing.
- Owner document preview.
- Exact document recovery.
- Cache restriction.
- MIME sniffing protection.
- Cross-user preview restriction.
- Cross-user listing isolation.
- Logout.
- Preview restriction after logout.

## Repository Security

The following paths are excluded from Git:

```text
.env
.venv/
instance/
uploads/
instance/app.db
```

No matching sensitive files were tracked in the verified repository.

The fresh clone was synchronized with origin/main and had a clean working tree.

## Permanent Integration Test Suite

File:

```text
tests/test_week1_integration.py
```

Nine integration test methods have been prepared.

| Test Category | Coverage |
|---|---|
| Authentication | Registration, login, password storage and logout |
| Guest access | Unauthorized GET and POST requests |
| Supported formats | Upload, encryption, exact preview recovery and audit logging |
| Ownership | Bidirectional listing and preview authorization |
| Rejected uploads | Invalid extensions, invalid content and size restrictions |
| Failure recovery | Database rollback and encrypted file cleanup |
| XSS | Filename output escaping |
| Integrity | Tampered and missing encrypted storage |
| PDF revalidation | Secure rejection during document preview |

Expected combined test count:

```text
Existing module tests: 84
New integration tests: 9
Expected total: 93
```

Final execution result: 93/93 PASS in 9.353 seconds.

## Known Qualifications

- Recorded counts refer to separate test executions and must not be treated as a count of unique tests.
- The permanent integration suite passed all nine test methods.
- PDF parser warnings occurred during malformed-file testing; the recorded test suites passed.
- A legitimate-looking PDF was rejected by the restrictive PDF policy. Its exact triggering feature was not investigated.
- PDF validation does not guarantee comprehensive sanitization.
- PDF resource deadlines are cooperative rather than hard timeouts.
- Server-side preview checks do not establish complete browser PDF isolation.
- Filesystem and database consistency tests cover specified failure scenarios, not all unexpected shutdowns.
- Actual CSRF protection, TOTP, account lockout, watermarking and recipient sharing remain scheduled for later tasks.
- No comprehensive production security audit has been performed.

## Milestone Status

## Final Week 1 Joint Verification

| Verification | Result |
|---|---|
| Person 1 verification PR | #7 |
| Person 1 merge commit | 34c16ef |
| Person 2 verification PR | #8 |
| Person 2 reviewed commit | 920460f |
| Integrated main baseline | 135157f |
| Original module tests | 84 |
| Application integration tests | 9 |
| Demonstration isolation tests | 14 |
| Combined automated tests | 107/107 PASS |
| Final test execution time | 25.303 seconds |
| Independent security checks | 45/45 PASS |
| Failed checks | 0 |
| Skipped checks | 0 |
| Verification exit code | 0 |

The 45 verification checks include execution of the complete
unit test suite and must not be added to the unit test count
as unique test cases.

Both developers' Week 1 implementation tasks have been
integrated and technically verified.

Final evidence: docs/evidence/week1_final_verification.md.

Final documentation integration, mutual milestone approval
and creation of the week1-done tag remain pending.

## Vulnerable Application Baseline

The vulnerable_app/ directory contains a separate local
demonstration baseline for controlled academic testing.

- Localhost binding on 127.0.0.1:5001.
- Independent database, upload directory and environment keys.
- Separate vulnerable_session cookie.
- Debug mode disabled.
- Fourteen automated configuration-isolation tests.
- No deliberate weakening has been introduced yet.

Use only synthetic documents and credentials.
Never deploy or expose this demonstration application
to a network.

Deferred hardening: disable dotenv environment-variable
interpolation during a future baseline refresh.
Use independently generated literal keys until then.

Separate cookie names prevent cookie-name collisions but
do not provide complete browser isolation.

Plaintext and Git scans are targeted inspections,
not comprehensive security proofs.