Secure Document Drop — Week 2 Handoff
CS-353 Information Security | NUST SEECS | Group 08
Historical Week 1 Implementation and Integration
Task	Implementation Commit	PR	Merge Commit	Status
W1-T1 Repository and scaffold	321c9f8	Initial setup	321c9f8	Complete
W1-T2 Flask and database	9b4bb87	#2	495d4e0	Complete
W1-T3 Base UI	733514a	#3	ade8b95	Complete
W1-T4 Registration and login	4b81754	#4	c570e7e	Complete
Person 2 integration	7b60fae	#1	d748773	Complete
W1-T5 Secure upload and list	ec35b15	#5	90646aa	Complete
W1-T6 Owner preview	d5602da	#6	51ae4a6	Complete
W1-T7 Person 1 verification	04f6b73	#7	34c16ef	Complete
Person 2 final verification	920460f	#8	135157f	Complete
The detailed README and HANDOFF updates for Tasks 5 and 6 were intentionally consolidated in Task 7.
The historical application baseline was 51ae4a6.
The final integrated Week 1 application baseline was 135157f.
W1-T1: Repository and Scaffold
Implemented:
Private GitHub repository.
Python virtual environment.
Pinned dependencies.
Independent local environment keys.
Environment configuration example.
Git ignore rules.
Project directory structure.
Shared development workflow.
Initial README and HANDOFF documentation.
Person 2 confirmed successful initial repository setup.
Status: Completed.
W1-T2: Flask Application and Database
Implemented:
Environment-based Flask configuration.
Startup protection against missing SECRET_KEY.
SQLite database schema.
Four database tables containing 33 columns.
Foreign key enforcement.
Database connection reuse.
Automatic connection cleanup.
UTC timestamp helper.
Client IP helper.
Repeatable database initialization.
Public home route.
Database initialization, schema verification, foreign key checks and connection management tests passed.
Status: Completed and merged into main.
W1-T3: Base User Interface
Implemented:
Reusable Jinja base template.
Responsive dark theme.
Session-dependent navigation.
Flash notifications.
POST-based logout form.
Generic HTTP error pages.
Automatic HTML escaping.
Reusable CSRF placeholder.
Local CSS stylesheet.
Verification:
All 13 consolidated automated interface checks passed.
Responsive layout visually verified at 400 x 800 pixels.
Generic error pages verified.
Internal exception details hidden from HTTP responses.
Status: Completed and merged into main.
W1-T4: Registration and Login
Implemented:
Flask authentication Blueprint.
Salted bcrypt password hashing.
Reusable password verification helpers.
Server-side registration validation.
Duplicate username rejection.
Parameterized authentication queries.
Neutral login failure messages.
Signed Flask sessions.
HttpOnly and SameSite=Lax cookie settings.
Protected dashboard.
Stale-session handling.
POST-only logout.
Verification:
Password hashing and validation checks passed.
Registration validation checks passed.
Authentication and session checks passed.
Dashboard protection checks passed.
All 14 post-merge authentication regression checks passed.
An initial login response comparison failed when using a shared test client with leftover flash messages. A corrected test using independent clients produced identical failure responses. No application code modification was required.
Status: Completed and merged into main.
Historical Week 1 Person 2 Security Module Integration
Development branch:
feature/p2-security-modules
Final reviewed commit:
7b60fae
Merge commit:
d748773
Pull request:
#1
Integrated Modules
crypto_store.py
validation.py
audit.py
ratelimit.py
watermark.py
Cryptographic Storage
Implemented:
ChaCha20-Poly1305 authenticated encryption.
256-bit environment-based encryption key.
Random 96-bit nonce.
128-bit authentication tag.
Filename-bound associated authenticated data.
Randomized storage filenames.
Strict filename and encryption key validation.
Collision-safe file creation.
Cleanup of partially written files.
Tampering and missing-file detection.
Upload Validation
Implemented:
PNG, JPEG and PDF allow-list.
5 MiB file-size restriction.
File signature verification.
Image decoding and integrity verification.
Image dimension and pixel limits.
Strict PDF parsing using pypdf.
Inspection of compressed PDF objects.
Rejection of selected active content and embedded files.
PDF page, object, depth and resource limits.
Other Modules
Audit logging is operational for successful uploads.
Rate-limiting infrastructure and account lockout interfaces are available.
Watermarking interfaces are available.
Account lockout and visible watermarking are scheduled for Week 2.
Automated alerts remain scheduled for later implementation.
Integration Verification
Initial source-code review completed.
Compatibility corrections requested and implemented.
Updated source code independently reviewed.
Original test suite expanded from 61 to 84 tests.
All 84 tests passed in an isolated review worktree.
All 84 tests passed after integration into main.
All 14 authentication regression checks passed.
Temporary review worktree safely removed.
Status: Completed and approved for Week 1 integration.
W1-T5: Secure Document Upload and Listing
Implementation commit:
ec35b15
Merge commit:
90646aa
Pull request:
#5
Implemented
Authenticated GET and POST upload endpoint.
Server-side upload validation.
Encrypted permanent document storage.
Document ownership association.
Parameterized document metadata insertion.
Upload audit logging.
Database rollback.
Encrypted file cleanup on failed upload.
Owner-filtered dashboard listing.
Responsive upload interface.
Document count and metadata display.
5 MiB document-size limit.
6 MiB HTTP request-body limit.
Verification
Test	Result
Valid PDF upload	PASS
Valid PNG upload	PASS
Valid JPEG upload	PASS
Randomized storage filenames	PASS
Unsupported extension rejection	PASS
Fake PDF rejection	PASS
File-size restriction	PASS
HTTP 413 request restriction	PASS
Unauthenticated GET upload	PASS
Unauthenticated POST upload	PASS
Bidirectional document-list isolation	PASS
Simulated audit failure rollback	PASS
Encrypted file cleanup	PASS
Filename HTML escaping	PASS
Database and storage consistency	PASS
Audit logging	PASS
Regression tests	84/84 PASS
Storage consistency verification confirmed:
Four document records.
Four encrypted files.
Four corresponding upload events.
No missing encrypted files.
No orphaned encrypted files.
Successful authenticated decryption of all four documents.
The simulated audit failure produced a generic HTTP 500 response without exposing the internal exception.
Status: Completed, merged and verified on main.
W1-T6: Secure Owner Document Preview
Implementation commit:
d5602da
Merge commit:
51ae4a6
Pull request:
#6
Implemented
Authenticated owner-only document preview.
Reusable document ownership helper.
Authorization before decryption.
IDOR protection.
In-memory authenticated decryption.
Allowed MIME-type verification.
Document-size consistency verification.
PDF revalidation.
Generic HTTP 404 responses for nonexistent and non-owned documents.
Generic HTTP 500 responses for missing or tampered encrypted files.
Preview buttons on the dashboard.
Restrictive preview security headers.
Separate Content Security Policies for document and HTML error responses.
Security Headers
Content-Disposition: inline
Cache-Control: no-store
Pragma: no-cache
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Content-Security-Policy
Verification
Test	Result
PNG preview	PASS
JPEG preview	PASS
PDF preview	PASS
Exact original document bytes recovered	PASS
MIME-type verification	PASS
Security response headers	PASS
Unauthorized preview blocked	PASS
Bidirectional ownership enforcement	PASS
Nonexistent document handling	PASS
Tampered file rejection	PASS
Missing file handling	PASS
PDF revalidation failure handling	PASS
Encrypted storage unchanged	PASS
Preview blocked after logout	PASS
Consolidated preview checks	59/59 PASS
Existing unit tests	84/84 PASS
The initial restrictive Content Security Policy prevented the custom 404 page from loading its stylesheet.
The policy was corrected by separating successful document responses from HTML error responses.
All 59 preview checks passed again after the correction.
Browser previews were confirmed working on the merged main branch.
Status: Completed, merged and verified.
W1-T7: Joint Week 1 Verification
A completely independent GitHub clone was created at commit 51ae4a6.
The fresh installation used:
Independent virtual environment.
Dependencies installed from requirements.txt.
Newly generated SECRET_KEY.
Newly generated DOC_KEY.
Independent SQLite database.
Independent document storage directory.
Fresh-Clone Results
Verification	Result
Repository clone	PASS
Dependency installation	PASS
Dependency compatibility	PASS
Database initialization	PASS
Application routes	PASS
Existing unit tests	84/84 PASS
End-to-end application checks	19/19 PASS
Sensitive-file ignore rules	PASS
Sensitive tracked files	None
Working tree	Clean
Total fresh-clone checks: 103 passed.
The end-to-end checks covered registration, login, upload, encryption, audit logging, ownership, preview security, logout and unauthorized access prevention.
Permanent application integration tests have been prepared in:
tests/test_week1_integration.py
The combined test suite passed all 93 tests in 9.353 seconds.
Final Week 1 Joint Verification
Verification	Result
Person 1 verification PR	#7
Person 1 merge commit	34c16ef
Person 2 verification PR	#8
Person 2 reviewed commit	920460f
Integrated main baseline	135157f
Original module tests	84
Application integration tests	9
Demonstration isolation tests	14
Combined automated tests	107/107 PASS
Final test execution time	25.303 seconds
Independent security checks	45/45 PASS
Failed checks	0
Skipped checks	0
Verification exit code	0
The 45 verification checks include execution of the complete
unit test suite and must not be added to the unit test count
as unique test cases.
Both developers' Week 1 implementation tasks have been
integrated and technically verified.
Final evidence: docs/evidence/week1_final_verification.md.
The Week 1 milestone was subsequently closed and tagged `week1-done`.
Vulnerable Application Baseline
The vulnerable_app/ directory contains a separate local
demonstration baseline for controlled academic testing.
Localhost binding on 127.0.0.1:5001.
Independent database, upload directory and environment keys.
Separate vulnerable_session cookie.
Debug mode disabled.
Fourteen automated configuration-isolation tests.
No deliberate weakening has been introduced yet.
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
Shared Module Interfaces
crypto_store.py
```python
save_encrypted(data: bytes) -> str
load_decrypted(stored_name: str) -> bytes
delete_file(stored_name: str) -> None
```
load_decrypted raises TamperedFileError when a stored file is missing, modified or otherwise fails authentication.
validation.py
```python
validate_upload(file_storage)
```
Returns:
```python
(ok, ext_or_error, data)
```
Successful validation returns the normalized extension and original document bytes.
Failed validation returns an error message and None.
audit.py
```python
log_event(link_id, action, ip, detail=None)
get_owner_audit_logs(owner_id)
check_alert(ip)
```
Supported audit actions:
UPLOAD
LINK_CREATE
VIEW
FAILED
REVOKE
DELETE
LOGIN
ALERT
The current audit function commits the shared database transaction.
W1-T5 relies on this behavior. Transaction-boundary changes must be coordinated between both developers.
ratelimit.py
```python
limiter
init_limiter(app)
is_locked(user_row)
register_failure(db, user_id)
reset_failures(db, user_id)
```
The account lockout functions are operational in Week 2. Both register_failure and reset_failures commit the shared connection. reset_failures must not clear an active lock. MAX_FAILURES = 5; LOCKOUT_SECONDS = 900.
watermark.py
```python
apply_watermark(data, mime, info)
```
Expected output:
```python
(bytes, str)
```
Required information fields:
purpose
recipient
link_public_id
viewed_at
ip
Week 2 implements this interface for PNG, JPEG and first-page PDF rendering. Returns watermarked PNG bytes and image/png; failures raise WatermarkError (ValueError). The IP field is accepted but not drawn in Week 2. Do not return original bytes on failure.
How to Run and Test
Follow the installation instructions in README.md.
Initialize the database:
```powershell
.\.venv\Scripts\python.exe -m flask --app app init-db
```
Run the application:
```powershell
.\.venv\Scripts\python.exe -m flask --app app run
```
Execute all automated tests:
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
Execute Week 1 integration tests:
```powershell
.\.venv\Scripts\python.exe -m unittest tests.test_week1_integration -v
```
Use synthetic documents for testing.
Each developer must maintain independent environment keys, databases and uploaded documents.
Week 2 Responsibilities
Person 1 — application and access control
Completed link creation, hashed token storage, expiry and atomic view limits, optional link passwords, revocation, document deletion, route authorization tests, partner integration, owner-specific audit route, and custom purpose/view-limit enhancements.
Person 2 — security modules
Completed visible watermarking, rate limiting and atomic account lockout, audit logging and owner-specific history queries, associated module tests and mutation-check script. The mutation script is not part of unittest discovery; no independent mutation-run result is asserted here.
Integrated Week 2 baseline
Task	Merge / reviewed commit	Status
W2-T1	`fa71bc7`	Merged
W2-T2	`156d2ed`	Merged
W2-T3	`0fa460d`	Merged
W2-T4	`7e43dd0`	Merged
W2-T5	`f81f60e`	Merged
P2 watermark	`549a0cc` (reviewed head)	Merged
P2 rate limit/lockout	`5b055c4` (reviewed head)	Merged
P2 audit	`6824e18` (reviewed head)	Merged
W2-T6	`cd3d72e` (merge), `07d7095` (implementation)	Merged
W2-T7	`p1/w2-t7-final-verification`	In progress
Agreed contracts and changes
`links.py`: random URL-safe tokens, SHA-256 token hashes, separate public IDs, UTC expiry, server-side validation and atomic claims. Custom purposes (1–60 characters) and integer view limits 1–100 supersede the original fixed-purpose/1–2-view restrictions. Default is one view; expiry options unchanged.
`claim_link_view` checks token hash and expected password hash together with expiry, revocation and view count; commits the claim. A processing failure after claim consumes a view.
Account lockout: five failures, 15 minutes; active locks are not cleared by reset. Login checks current account state before authorizing a session. Rate limits: 10/min login, 5/min registration, 20/min recipient access per connection IP. Recipient limit is shared across tokens/methods; no five-failure link lockout.
Audit detail prefix for known document events: `document_id=<id>; owner_id=<id>`. Owner history uses recorded ownership, excludes global authentication events, survives deletion and uses no-store responses. Do not pass raw credentials or tokens to audit logging.
`log_event`, `register_failure` and `reset_failures` commit their shared database connection; coordinate any transaction-boundary changes.
Watermark information fields: purpose, recipient, link_public_id, viewed_at, ip. PNG output only; first page for PDF; no unwatermarked fallback. Small images may be enlarged within resource limits. pypdfium2==5.14.0 is pinned; requirements converted to UTF-8.
Document deletion invalidates all links before removing encrypted storage; history retained. Filesystem and database are not one atomic transaction.
No database schema change was required.
Week 2 verification
Check	Result
Person 1 pre-integration suite	152 passed
Combined partner review	256 executed; final status was cropped
Initial integrated suite	265 executed; 264 passed; 1 skipped
Final integrated baseline	268 executed; 267 passed; 1 skipped; 0 failures
Baseline runtime	57.576 seconds; exit code 0
Diagnostic baseline	64.539 seconds; same outcome
Optional skip	Tesseract OCR not installed
Dependencies	No broken requirements
Manual checks	User confirmed watermark delivery, Activity Log, account lockout and sharing enhancements working
Review worktree	Removed after aborting temporary merge
Cleanup follow-up	35 executed in 10.232 seconds; screenshot does not show final status
Resource warnings identified: unclosed SQLite test connection and multipart test input streams. Cleanup edits are limited to test code; final post-cleanup verification remains pending. No new production features are required for W2-T7.
Week 2 closure gates
[x] Merge W2-T1–T6 and partner modules.
[x] Verify integrated baseline and dependencies.
[x] Remove temporary review worktree.
[ ] Confirm cleanup test results and final regression run.
[ ] Merge consolidated README, HANDOFF and verification evidence.
[ ] Obtain mutual approval of final integrated milestone.
[ ] Create and push `week2-done` only after the above gates.
Week 3 starting point
Continue from the final approved Week 2 baseline. Coordinate TOTP enrollment and pending-login flow, full CSRF enforcement, hidden/per-view watermarking, alerts, upload-time EXIF stripping and further session/header hardening. Refresh the isolated vulnerable baseline in a coordinated separate task; disable dotenv interpolation there as previously deferred. Keep the demo localhost-only with separate keys, paths and cookies. Do not copy actual secrets or real documents into evidence.
Known Limitations
Actual CSRF protection is not implemented yet.
TOTP is not implemented yet.
Rate limiting is in-memory and per process; not suitable as a distributed production control.
Recipient links use localhost HTTP and first-page PDF rendering only.
Individual link passwords have no five-attempt lockout; recipient rate limits apply instead.
Claimed views may be consumed on processing failure.
Automated alerts, hidden/per-view watermarking and upload-time EXIF stripping remain pending.
PDF validation is not comprehensive sanitization.
PDF processing deadlines are cooperative.
Native PDF preview is not isolated server-side rendering.
Multipart parsing may temporarily spool plaintext to disk.
Database and filesystem operations are not fully atomic together.
Database metadata and audit records are not encrypted by the document storage mechanism.
Audit logs are not tamper-proof.
Browser previews cannot prevent screenshots.
Neutral authentication errors do not eliminate timing-based enumeration.
Common-password screening is not implemented.
Logout does not revoke previously copied valid cookies.
Secure session cookies require HTTPS deployment.
Physical mobile device compatibility has not been independently verified.
The application is an academic prototype and is not production-ready.
Final Week 1 Closure Checklist
[x] Complete Tasks 1 through 6.
[x] Integrate Person 2 security modules.
[x] Complete independent module testing.
[x] Complete fresh-clone verification.
[x] Prepare consolidated documentation.
[x] Execute permanent integration test suite.
[x] Commit and push Person 1 W1-T7.
[x] Review and merge PR #7.
[x] Obtain Person 2 independent verification.
[x] Review and verify partner corrections.
[x] Review all four browser screenshots.
[x] Merge Person 2 PR #8.
[x] Synchronize and verify integrated main.
[x] Pass all 107 automated tests.
[x] Pass all 45 verification checks.
[x] Final documentation merged.
[x] Week 1 milestone tag created (`week1-done`).
Historical approval details are not independently reverified here. Week 2 approval is a separate pending gate.
Development Rules
Synchronize main before beginning a task.
Use separate task branches.
Stage only intended files.
Never commit environment secrets.
Never commit local databases.
Never commit uploaded documents.
Never commit virtual environments.
Never force-push shared branches.
Coordinate database and shared-interface changes.
Perform security tests only against authorized local applications.
Do not expose personal information or complete session cookies in evidence.
Do not claim planned mechanisms are operational before implementation and verification.


## Week 3 Final Verification Handoff

**Date:** 2026-12-14

### Completed implementation

Week 3 includes TOTP authentication, CSRF protection, security-header
hardening, hidden steganographic marking, recipient-specific watermark
tracing, suspicious-activity alerts, and PNG/JPEG sanitization.

Six controlled attack demonstrations are documented in
`docs/evidence/attack1.md` through `attack6.md`.

### Verification results

- Full regression: 568 tests executed, 567 passed, 1 optional OCR skip.
- Failures: 0.
- Attack 4 focused tests: 7 passed.
- Attack 4 mutation verification: 7/7 caught.
- Dependency check: PASS.
- Git diff check: PASS.

### Remaining milestone steps

1. Review and merge the finalization pull request.
2. Verify the merged code using a clean clone.
3. Obtain partner approval.
4. Create and push the `week3-done` tag after approval.

### Limitations

This is a localhost academic prototype. Security demonstrations use
synthetic data and controlled test clients/disposable fixtures.
Live two-server browser testing has not been established.

Image sanitization changes original PNG/JPEG bytes before encryption.
Visible and hidden watermarks do not prevent copying or establish
cryptographic proof of authorship.

Never commit environment keys, databases, uploaded documents, or test logs.
