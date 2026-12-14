
## Week 3 Final Integrated Status

**Verification date:** 2026-12-14

Week 3 implementation includes TOTP two-factor authentication, CSRF
protection, security-header hardening, hidden steganographic marking,
recipient-specific watermark tracing, suspicious-activity alerts, and
PNG/JPEG metadata sanitization.

Six controlled security attack demonstrations are documented in
`docs/evidence/attack1.md` through `attack6.md`.

**Final verification:**
- 568 automated tests executed.
- 567 passed, 0 failed, 1 optional OCR test skipped.
- Attack 4 mutation verification: 7/7 mutants caught.
- Dependency check: PASS.
- Git diff check: PASS.

The attack demonstrations use synthetic data and isolated local test
clients or disposable comparison fixtures. They do not constitute
live two-server browser testing.

This remains a localhost academic prototype, not a production service.
Image sanitization can change uploaded bytes before encryption.
Hidden marks are not cryptographic proof of origin, and visible
watermarks do not prevent copying or screenshots.

The older Week 1 and Week 2 sections below are retained as historical
milestone records.

---

Secure Document Drop
A Flask-based information security course project for CS-353, NUST SEECS, Group 08. The goal is controlled, temporary sharing of confidential documents. The integrated Week 2 implementation supports authenticated encrypted upload, owner-only preview, controlled recipient sharing, visible watermarking, account lockout, rate limiting and owner-specific audit history. This is a localhost academic prototype, not a production service.
Current Functionality
Salted bcrypt account passwords; signed Flask sessions; POST-only logout.
Validated PNG, JPEG and PDF uploads (5 MiB document limit; 6 MiB request limit).
ChaCha20-Poly1305 authenticated encryption, randomized storage filenames and filename-bound AAD.
Owner-only listing, preview, link creation, revocation and document deletion.
Cryptographically random recipient tokens, stored only as SHA-256 hashes; separate public link IDs.
UTC expiration (1, 24, 48 or 168 hours), optional bcrypt link passwords and atomic view limits of 1–100 (default 1).
Predefined sharing purposes plus a custom purpose of 1–60 characters when Other is selected.
Visible watermarked PNG delivery for PNG/JPEG and the first page of PDF documents.
Login rate limiting (10/minute), registration (5/minute) and recipient access (20/minute), per connection IP.
Account lockout after five consecutive failed logins for 15 minutes; successful login resets eligible failure counters.
Database-backed audit events and authenticated owner-specific document activity history.
Parameterized SQL, Jinja escaping, restrictive document response headers, generic error pages and responsive dark-themed UI.
Technology Stack
Technology	Purpose
Python	Application development
Flask	Web application framework
SQLite	Database
bcrypt	Password hashing
Cryptography	Authenticated document encryption
Pillow	Image validation and visible watermarking
pypdfium2	First-page PDF rendering (5.14.0)
pypdf	PDF parsing and validation
python-dotenv	Environment configuration
Flask-Limiter	Per-IP rate limiting
Flask-WTF	Planned CSRF protection
PyOTP	Planned TOTP authentication
QRCode	Planned TOTP enrollment
HTML, CSS and Jinja	User interface
Python 3.14.5 was used during Week 1 and Week 2 verification.
Local Setup (Windows PowerShell)
The repository is private. Authorized GitHub access is required.
1. Clone the Repository
```powershell
git clone https://github.com/qasimghazanfar676-jpg/Secure_Document_Drop.git
cd Secure_Document_Drop
```
2. Create the Virtual Environment
```powershell
python -m venv .venv
```
3. Install Dependencies
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
```
4. Generate Local Environment Configuration
Run this command only once when `.env` does not already exist:
```powershell
.\.venv\Scripts\python.exe -c "import secrets; from pathlib import Path; Path('.env').open('x', encoding='utf-8').write('SECRET_KEY=' + secrets.token_hex(32) + '\nDOC_KEY=' + secrets.token_hex(32) + '\nDATABASE_PATH=instance/app.db\n')"
```
Exclusive creation mode prevents accidental replacement of existing keys.
Each developer maintains independent local environment keys, databases and uploaded documents.
Never commit the `.env` file.
Changing DOC_KEY makes previously encrypted documents unreadable unless the original key remains available. Changing SECRET_KEY invalidates previously signed session cookies.
5. Initialize the Database
```powershell
.\.venv\Scripts\python.exe -m flask --app app init-db
```
Expected output:
```text
Database initialized successfully.
```
Database initialization is repeatable and does not delete existing records.
6. Run the Application
```powershell
.\.venv\Scripts\python.exe -m flask --app app run
```
Open:
http://127.0.0.1:5000
Stop the server using Ctrl+C.
The Flask development server is intended for local testing only.
Project Architecture
```text
Secure_Document_Drop/
|-- app.py, auth.py, db.py, schema.sql
|-- crypto_store.py, validation.py
|-- links.py, audit.py, ratelimit.py, watermark.py
|-- requirements.txt, .env.example, .gitignore
|-- README.md, HANDOFF.md
|-- templates/    # authentication, dashboard, upload, sharing,
|                 # link password, deletion, audit and error pages
|-- static/       # style.css, share.js
|-- tests/        # module tests, route tests, integration tests,
|                 # Week 1 verifier and Week 2 mutation script
|-- vulnerable_app/  # isolated Week 1 demonstration baseline
`-- docs/evidence/   # non-sensitive verification records
```
Local environment files, virtual environments, databases and encrypted uploads are excluded from version control.
Module Responsibilities
Module	Responsibility
app.py	Application configuration, upload, preview, sharing, revocation, deletion, audit routes and error handling
auth.py	Registration, login, password hashing, lockout integration and session protection
db.py	SQLite connections, timestamps and client IP retrieval
schema.sql	Shared database schema
crypto_store.py	Encryption, authenticated decryption and file deletion
validation.py	Upload validation and resource limits
links.py	Token generation/hashing, sharing validation, status and atomic view claims
audit.py	Database-backed audit logging and owner-specific history
ratelimit.py	Rate limiting and atomic account lockout
watermark.py	Visible watermarking and first-page PDF rendering
templates/	Server-rendered HTML templates
static/	Local CSS stylesheet and sharing-form JavaScript
tests/	Automated security and application integration tests
docs/evidence/	Non-sensitive verification records
Database Schema
The SQLite database contains four tables:
users
documents
links
audit_log
Foreign key enforcement is enabled.
The links table stores token hashes, public IDs, recipient/purpose metadata, expiry, view counters, revocation status and optional password hashes. Audit history retains ownership metadata after document/link deletion. No Week 2 schema migration was required.
Application Routes
Route	Methods	Access
/	GET	Public
/register	GET, POST	Account registration
/login	GET, POST	Authentication
/logout	POST	Session clearing
/dashboard	GET	Authenticated user
/upload	GET, POST	Authenticated user
/document/int:document_id/preview	GET	Document owner only
/documents/int:doc_id/share	GET, POST	Document owner only
/s/<token>	GET, POST	Valid recipient token; password when configured
/links/int:link_id/revoke	POST	Document owner only
/documents/int:doc_id/delete	GET, POST	Document owner only; POST confirmation required
/audit	GET	Authenticated owner-specific history
Authentication
The application uses a Flask authentication Blueprint and reusable authentication helpers.
Registration Policy
Usernames contain 3 to 30 ASCII letters, digits or underscores.
Surrounding whitespace is stripped on the server.
Passwords must contain at least 10 characters.
Passwords must not exceed 72 UTF-8 bytes.
Password confirmation must match.
Duplicate usernames are rejected.
Passwords are stored using salted bcrypt hashes.
Login Abuse Controls
Login: 10 requests/minute per IP; registration: 5/minute per IP.
Five failed account login attempts trigger a 15-minute lockout. Correct credentials cannot bypass an active lock; attempts during the lock do not extend it.
Successful login clears eligible failed attempts; final authorization rechecks the account within a write transaction.
Invalid credentials and locked accounts use the same generic failure message.
Account lockout does not apply to individual sharing links or invalidate existing sessions.
Session Security
Successful login clears previous session state.
The authenticated user ID is stored in the Flask session.
HttpOnly is enabled.
SameSite is configured as Lax.
Secure is disabled for localhost HTTP testing only.
Logout uses POST.
Protected routes require authentication.
Flask session cookies are signed, not encrypted.
Secure Document Upload
The upload process follows these steps:
Verify the authenticated user.
Retrieve the submitted document.
Validate the extension, file content and size.
Encrypt the document.
Store the encrypted bytes under a random filename.
Insert document metadata using parameterized SQL.
Record the UPLOAD audit event.
Commit the database transaction.
Redirect to the dashboard.
If an operation fails before the database transaction commits, the application rolls back pending changes and attempts to remove the encrypted file.
Upload Validation
Supported formats:
PNG
JPG and JPEG
PDF
The validation mechanism checks:
Allowed extensions.
File signatures.
Empty files.
File size.
Invalid filenames.
Image structure and dimensions.
Image pixel count.
PDF structure.
Unsupported password-protected PDFs.
Selected unsafe PDF actions and embedded content.
PDF resource consumption limits.
PDF validation uses pypdf with strict parsing and inspection of compressed objects.
Defence in Depth
Security Layer	Restriction
Flask request-body limit	6 MiB
Document validation limit	5 MiB
The difference allows normal multipart form overhead while enforcing the actual document-size policy.
Document Encryption
Documents are encrypted using ChaCha20-Poly1305.
Encryption properties:
256-bit encryption key.
Random 96-bit nonce.
128-bit authentication tag.
Storage filename used as AAD.
Random 32-character hexadecimal storage filename with a .bin extension.
Encrypted file structure:
```text
12-byte nonce || ciphertext || 16-byte authentication tag
```
Encrypted file size equals the original document size plus 28 bytes.
Filename-bound AAD prevents an encrypted document from being substituted under another valid storage filename without authentication failure.
The original document filename is retained as database metadata and is not used as the storage path.
Ownership-Based Access Control
The dashboard retrieves documents belonging only to the authenticated user.
Document preview queries match both document ID and owner ID:
```sql
WHERE id = ? AND owner_id = ?
```
Authorization occurs before decryption.
This prevents unauthorized access through manipulated document identifiers in the tested preview endpoint.
Unknown documents and documents belonging to another user return HTTP 404.
Secure Document Preview
The preview workflow:
Verify authentication.
Verify document ownership.
Retrieve the encrypted document.
Authenticate and decrypt the document in memory.
Verify document size and allowed MIME type.
Revalidate PDF content when applicable.
Return the document with security headers.
Missing or tampered encrypted documents produce a generic HTTP 500 response.
The preview implementation does not create additional plaintext files in document storage.
Preview Security Headers
Content-Disposition: inline
Cache-Control: no-store
Pragma: no-cache
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Content-Security-Policy
Separate CSP policies are applied to successful document responses and HTML error responses.
Controlled Recipient Sharing
Sign in, upload a synthetic document and select Share from the dashboard.
Enter the recipient, select a predefined purpose or choose Other and enter a custom purpose (1–60 characters).
Select expiry (1 hour, 24 hours, 48 hours or 7 days), maximum views (1–100, default 1), and optionally a link password (minimum 6 characters, maximum 72 UTF-8 bytes).
Generate and copy the access URL immediately. The raw token is not retained for later retrieval; only its SHA-256 hash is stored. The six-hex-character public ID is not an access credential.
Open the link in a separate browser session on the same computer. A protected link prompts for its password before consuming a view.
The server validates form values and claims views with a conditional atomic SQL UPDATE checking expiry, revocation, view availability, token hash and password hash. Wrong passwords and password-form GET requests do not consume views; HEAD does not consume views. Once claimed, a view is not refunded if decryption, rendering or auditing fails. Unavailable known links return 410; unknown/deleted links return 404. Recipient access is limited to 20 requests/minute per IP across tokens and methods.
Visible Watermarking
The recipient receives an in-memory PNG with repeated purpose, recipient, public link ID and UTC viewing time. PDF delivery renders only the first page; the original PDF is not delivered through the recipient route. Owner previews remain separate. The encrypted original is unchanged. Processing failures return a generic error, never an unwatermarked fallback. Watermarks deter misuse but cannot prevent screenshots or guarantee readability for every font, script or image geometry.
Revocation and Deletion
Revocation is a POST-only owner action and is idempotent. Document deletion requires explicit confirmation, removes all associated links and document metadata before attempting encrypted-file removal, and preserves audit history. Storage cleanup failure may leave an inaccessible encrypted orphan and returns an error. Previously delivered copies cannot be recalled. Concurrent requests already authorized may finish; revocation is not a recall mechanism.
Audit Logging
Audit actions: `UPLOAD`, `LINK_CREATE`, `VIEW`, `FAILED`, `REVOKE`, `DELETE`, `LOGIN`, `ALERT` (reserved for future alerting).
Records contain action, IP, UTC timestamp, optional link ID and detail. Document events begin with `document_id=<id>; owner_id=<id>`. Owner queries use this recorded ownership, rather than a potentially reused link ID, and retain history after deletion. Authentication and unattributed global events are recorded but excluded from the owner document activity page. Raw passwords and access tokens must never be passed to the audit logger; its redaction is supplementary, not a guarantee.
`log_event` commits the shared connection. Automated alerts remain pending.
User Interface
The application uses Flask, Jinja and a local CSS stylesheet and sharing-form JavaScript.
Implemented interface components:
Public home page.
Registration page.
Login page.
Protected dashboard.
Document upload form.
Owner-specific document table.
Preview, Share and Delete buttons.
Sharing form with custom purpose and numeric view limit.
Sharing result, recipient password prompt, link status and revocation controls.
Owner-specific Activity Log and deletion confirmation.
Session-dependent navigation.
Flash notifications.
Responsive dark theme.
Generic HTTP error pages.
No external CSS frameworks or CDN dependencies are required.
Error Handling
HTTP Status	Purpose
400	Invalid request or rejected document
401	Invalid credentials, active lockout or incorrect link password
403	Access denied
404	Resource not found or unauthorized document
405	Unsupported HTTP method
410	Known sharing link unavailable
413	Request exceeds allowed size
429	Rate limit exceeded
500	Internal server error
Unexpected implementation details remain in server-side logs rather than being disclosed through HTTP responses.
Security Principles
Principle	Implementation
Confidentiality	Encrypted storage and document ownership checks
Integrity	Poly1305 authentication and parameterized SQL
Availability	File-size and parser resource restrictions, rate limiting
Accountability	Document and authentication audit logging; visible watermarks
Defence in Depth	Multiple validation and authorization layers
Least Privilege	Owner-specific document access
Automated Testing
Run the complete suite from the project root:
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
Targeted Week 2 integration tests:
```powershell
.\.venv\Scripts\python.exe -m unittest tests.test_week2_integration -v
```
Tests use synthetic data, temporary databases and independent keys/storage. Negative tests deliberately generate some server errors and PDF parser warnings.
Verification	Result
Week 1 historical integrated suite	107 passed
Week 2 integrated baseline `cd3d72e`	268 executed; 267 passed; 1 skipped; 0 failed
Full baseline runtime	57.576 seconds
Diagnostic baseline runtime	64.539 seconds; same outcome
Dependency compatibility	No broken requirements
Optional skipped check	Tesseract OCR (not installed)
Cleanup follow-up	35 tests executed in 10.232 seconds; final status cropped in screenshot
The baseline results are verified; the post-cleanup full suite remains to be confirmed before milestone tagging. The resource warnings were traced to an unclosed test SQLite connection and multipart test input streams. Tests do not prove the absence of all vulnerabilities.
Historical evidence: `docs/evidence/week1_verification.md` and `docs/evidence/week1_final_verification.md`.
Development Status
Task	Status
Week 1	Completed; `week1-done` milestone
W2-T1 Secure link creation	Merged
W2-T2 Recipient access	Merged
W2-T3 Link password protection	Merged
W2-T4 Revocation and deletion	Merged
W2-T5 Route authorization tests	Merged
W2-T6 Partner security integration and sharing enhancements	Merged (`cd3d72e`)
W2-T7 Final verification and documentation	In progress
Week 2 functional verification is complete on the integrated baseline. Final cleanup verification, documentation merge, partner approval and `week2-done` tag are pending.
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
The historical Week 1 milestone was subsequently closed and tagged `week1-done`.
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
Planned Security Features
Week 3 and later work, subject to the agreed workplan:
TOTP-based two-factor authentication and enrollment.
Full CSRF protection (the existing sharing-form nonce is not comprehensive CSRF protection).
Hidden steganographic and per-view forensic watermarking.
Automated suspicious-activity alerts.
Upload-time EXIF metadata stripping.
Further session and security-header hardening, HTTPS deployment preparation and controlled attack demonstrations.
The isolated vulnerable demonstration remains at its Week 1 baseline until a coordinated refresh.
Known Security Limitations
Recipient URLs are currently generated for localhost HTTP only.
Rate limits use process-local memory and reset on restart; distributed deployment requires shared storage and trusted proxy configuration.
Recipient PDFs expose only the first page; visible watermarks are not DRM.
Account lockout does not lock individual document links; shared-IP limits can affect legitimate users.
A claimed view may be consumed even if processing fails.
PDF validation reduces risk but does not guarantee comprehensive sanitization.
Legitimate interactive PDFs may be rejected.
PDF processing deadlines are cooperative rather than hard execution timeouts.
Native browser PDF preview is not equivalent to isolated server-side rendering.
Flask multipart parsing may temporarily spool plaintext to disk before encryption.
SQLite and filesystem operations are not fully atomic together during crashes or unexpected failures.
Database metadata and audit records are not encrypted by the document storage mechanism.
Audit records are not tamper-proof.
Browser previews cannot prevent screenshots or retention of viewed content.
Common-password screening is not implemented.
Neutral authentication errors do not eliminate timing-based username enumeration.
Previously copied valid session cookies may remain usable after logout.
POST and SameSite alone do not provide comprehensive CSRF protection.
HTTPS and Secure session cookies are required for deployment.
Physical mobile device compatibility has not been independently verified.
Automated tests verify specified scenarios, not every possible vulnerability.
This application is an academic prototype and is not currently production-ready.
Development Workflow
Before beginning a development task:
```powershell
git checkout main
git pull --ff-only origin main
git status
```
Development rules:
Use separate development branches.
Stage only intended files.
Review and test functionality before committing.
Merge through reviewed pull requests.
Never force-push shared branches.
Coordinate changes to database schemas and shared interfaces.
Never commit environment keys, databases, uploaded documents or virtual environments.
Use synthetic documents for security tests.
Do not expose personal information or complete session cookie values in evidence.
Keep Flask debug mode disabled during ordinary testing.
Perform security tests only against authorized local environments.
See HANDOFF.md for completed milestones, responsibilities and the Week 2 integration and Week 3 handoff.
Academic Information
University: NUST
School: SEECS
Course: CS-353 Information Security
Project: Secure Document Drop
Group: 08