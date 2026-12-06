# Secure Document Drop

A Flask-based information security course project for CS-353, NUST SEECS, Group 08. The goal is controlled, temporary sharing of confidential documents. The Week 1 implementation supports authenticated upload, encrypted storage and owner-only preview. Recipient sharing is not implemented yet.

## Current Functionality

- Registration and login using salted bcrypt password hashes.
- POST-only logout.
- Signed Flask session cookies with HttpOnly and SameSite=Lax.
- PNG, JPEG and PDF upload validation.
- 5 MiB file-size limit and 6 MiB HTTP request-body limit.
- ChaCha20-Poly1305 authenticated encryption.
- Randomized encrypted storage filenames.
- Filename-bound Associated Authenticated Data (AAD).
- Parameterized SQL queries.
- Ownership-based document listing and preview.
- Upload audit logging.
- Database rollback and encrypted-file cleanup on failed uploads.
- In-memory authenticated document decryption.
- PDF revalidation before preview.
- Preview security headers.
- Responsive dark-themed interface.
- Jinja automatic HTML escaping.
- Generic HTTP error pages.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Application development |
| Flask | Web application framework |
| SQLite | Database |
| bcrypt | Password hashing |
| Cryptography | Authenticated document encryption |
| Pillow | Image validation |
| pypdf | PDF parsing and validation |
| python-dotenv | Environment configuration |
| Flask-Limiter | Rate-limiting infrastructure |
| Flask-WTF | Planned CSRF protection |
| PyOTP | Planned TOTP authentication |
| QRCode | Planned TOTP enrollment |
| HTML, CSS and Jinja | User interface |

Python 3.14.5 was used during Week 1 verification.

## Local Setup (Windows PowerShell)

The repository is private. Authorized GitHub access is required.

### 1. Clone the Repository

```powershell
git clone https://github.com/qasimghazanfar676-jpg/Secure_Document_Drop.git
cd Secure_Document_Drop
```

### 2. Create the Virtual Environment

```powershell
python -m venv .venv
```

### 3. Install Dependencies

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
```

### 4. Generate Local Environment Configuration

Run this command only once when `.env` does not already exist:

```powershell
.\.venv\Scripts\python.exe -c "import secrets; from pathlib import Path; Path('.env').open('x', encoding='utf-8').write('SECRET_KEY=' + secrets.token_hex(32) + '\nDOC_KEY=' + secrets.token_hex(32) + '\nDATABASE_PATH=instance/app.db\n')"
```

Exclusive creation mode prevents accidental replacement of existing keys.

Each developer maintains independent local environment keys, databases and uploaded documents.

Never commit the `.env` file.

Changing DOC_KEY makes previously encrypted documents unreadable unless the original key remains available. Changing SECRET_KEY invalidates previously signed session cookies.

### 5. Initialize the Database

```powershell
.\.venv\Scripts\python.exe -m flask --app app init-db
```

Expected output:

```text
Database initialized successfully.
```

Database initialization is repeatable and does not delete existing records.

### 6. Run the Application

```powershell
.\.venv\Scripts\python.exe -m flask --app app run
```

Open:

http://127.0.0.1:5000

Stop the server using Ctrl+C.

The Flask development server is intended for local testing only.

## Project Architecture

```text
Secure_Document_Drop/
|-- app.py
|-- auth.py
|-- db.py
|-- schema.sql
|-- crypto_store.py
|-- validation.py
|-- audit.py
|-- ratelimit.py
|-- watermark.py
|-- requirements.txt
|-- .env.example
|-- .gitignore
|-- README.md
|-- HANDOFF.md
|-- templates/
|   |-- base.html
|   |-- home.html
|   |-- error.html
|   |-- _csrf.html
|   |-- register.html
|   |-- login.html
|   |-- dashboard.html
|   `-- upload.html
|-- static/
|   `-- style.css
|-- tests/
|   |-- __init__.py
|   |-- pdf_samples.py
|   |-- test_crypto_store.py
|   |-- test_validation.py
|   |-- test_interfaces.py
|   |-- test_week1_integration.py
|   |-- test_vulnerable_isolation.py
|   |-- verify_week1_p2.py
|   `-- attacks/
|-- vulnerable_app/
`-- docs/
    `-- evidence/
```

Local environment files, virtual environments, databases and encrypted uploads are excluded from version control.

## Module Responsibilities

| Module | Responsibility |
|---|---|
| app.py | Application configuration, routes, upload integration, document preview and error handling |
| auth.py | Registration, login, password hashing and session protection |
| db.py | SQLite connections, timestamps and client IP retrieval |
| schema.sql | Shared database schema |
| crypto_store.py | Encryption, authenticated decryption and file deletion |
| validation.py | Upload validation and resource limits |
| audit.py | Database-backed audit logging |
| ratelimit.py | Rate-limiting infrastructure and account lockout interfaces |
| watermark.py | Planned watermarking interface |
| templates/ | Server-rendered HTML templates |
| static/ | Local CSS stylesheet |
| tests/ | Automated security and application integration tests |
| docs/evidence/ | Non-sensitive verification records |

## Database Schema

The SQLite database contains four tables:

- users
- documents
- links
- audit_log

Foreign key enforcement is enabled.

The links table is available, but recipient-sharing functionality is scheduled for Week 2.

## Application Routes

| Route | Methods | Access |
|---|---|---|
| / | GET | Public |
| /register | GET, POST | Account registration |
| /login | GET, POST | Authentication |
| /logout | POST | Session clearing |
| /dashboard | GET | Authenticated user |
| /upload | GET, POST | Authenticated user |
| /document/<int:document_id>/preview | GET | Document owner only |

## Authentication

The application uses a Flask authentication Blueprint and reusable authentication helpers.

### Registration Policy

- Usernames contain 3 to 30 ASCII letters, digits or underscores.
- Surrounding whitespace is stripped on the server.
- Passwords must contain at least 10 characters.
- Passwords must not exceed 72 UTF-8 bytes.
- Password confirmation must match.
- Duplicate usernames are rejected.
- Passwords are stored using salted bcrypt hashes.

### Session Security

- Successful login clears previous session state.
- The authenticated user ID is stored in the Flask session.
- HttpOnly is enabled.
- SameSite is configured as Lax.
- Secure is disabled for localhost HTTP testing only.
- Logout uses POST.
- Protected routes require authentication.
- Flask session cookies are signed, not encrypted.

## Secure Document Upload

The upload process follows these steps:

1. Verify the authenticated user.
2. Retrieve the submitted document.
3. Validate the extension, file content and size.
4. Encrypt the document.
5. Store the encrypted bytes under a random filename.
6. Insert document metadata using parameterized SQL.
7. Record the UPLOAD audit event.
8. Commit the database transaction.
9. Redirect to the dashboard.

If an operation fails before the database transaction commits, the application rolls back pending changes and attempts to remove the encrypted file.

### Upload Validation

Supported formats:

- PNG
- JPG and JPEG
- PDF

The validation mechanism checks:

- Allowed extensions.
- File signatures.
- Empty files.
- File size.
- Invalid filenames.
- Image structure and dimensions.
- Image pixel count.
- PDF structure.
- Unsupported password-protected PDFs.
- Selected unsafe PDF actions and embedded content.
- PDF resource consumption limits.

PDF validation uses pypdf with strict parsing and inspection of compressed objects.

### Defence in Depth

| Security Layer | Restriction |
|---|---|
| Flask request-body limit | 6 MiB |
| Document validation limit | 5 MiB |

The difference allows normal multipart form overhead while enforcing the actual document-size policy.

## Document Encryption

Documents are encrypted using ChaCha20-Poly1305.

Encryption properties:

- 256-bit encryption key.
- Random 96-bit nonce.
- 128-bit authentication tag.
- Storage filename used as AAD.
- Random 32-character hexadecimal storage filename with a .bin extension.

Encrypted file structure:

```text
12-byte nonce || ciphertext || 16-byte authentication tag
```

Encrypted file size equals the original document size plus 28 bytes.

Filename-bound AAD prevents an encrypted document from being substituted under another valid storage filename without authentication failure.

The original document filename is retained as database metadata and is not used as the storage path.

## Ownership-Based Access Control

The dashboard retrieves documents belonging only to the authenticated user.

Document preview queries match both document ID and owner ID:

```sql
WHERE id = ? AND owner_id = ?
```

Authorization occurs before decryption.

This prevents unauthorized access through manipulated document identifiers in the tested preview endpoint.

Unknown documents and documents belonging to another user return HTTP 404.

## Secure Document Preview

The preview workflow:

1. Verify authentication.
2. Verify document ownership.
3. Retrieve the encrypted document.
4. Authenticate and decrypt the document in memory.
5. Verify document size and allowed MIME type.
6. Revalidate PDF content when applicable.
7. Return the document with security headers.

Missing or tampered encrypted documents produce a generic HTTP 500 response.

The preview implementation does not create additional plaintext files in document storage.

### Preview Security Headers

- Content-Disposition: inline
- Cache-Control: no-store
- Pragma: no-cache
- X-Content-Type-Options: nosniff
- X-Frame-Options: DENY
- Referrer-Policy: no-referrer
- Content-Security-Policy

Separate CSP policies are applied to successful document responses and HTML error responses.

## Audit Logging

Successful uploads generate an UPLOAD audit event.

Recorded information includes:

- Document ID.
- Owner ID.
- Client IP address.
- UTC timestamp.
- Action type.

Automated security alerts remain scheduled for later implementation.

## User Interface

The application uses Flask, Jinja and a local CSS stylesheet.

Implemented interface components:

- Public home page.
- Registration page.
- Login page.
- Protected dashboard.
- Document upload form.
- Owner-specific document table.
- Preview buttons.
- Session-dependent navigation.
- Flash notifications.
- Responsive dark theme.
- Generic HTTP error pages.

No external CSS frameworks or CDN dependencies are required.

## Error Handling

| HTTP Status | Purpose |
|---|---|
| 400 | Invalid request or rejected document |
| 401 | Invalid authentication credentials |
| 403 | Access denied |
| 404 | Resource not found or unauthorized document |
| 405 | Unsupported HTTP method |
| 413 | Request exceeds allowed size |
| 500 | Internal server error |

Unexpected implementation details remain in server-side logs rather than being disclosed through HTTP responses.

## Security Principles

| Principle | Implementation |
|---|---|
| Confidentiality | Encrypted storage and document ownership checks |
| Integrity | Poly1305 authentication and parameterized SQL |
| Availability | File-size and parser resource restrictions |
| Accountability | Upload audit logging |
| Defence in Depth | Multiple validation and authorization layers |
| Least Privilege | Owner-specific document access |

## Automated Testing

Run the complete test suite:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Run Week 1 application integration tests independently:

```powershell
.\.venv\Scripts\python.exe -m unittest tests.test_week1_integration -v
```

Integration tests use temporary databases, independently generated encryption keys and temporary storage directories.

The original security module suite contains 84 tests.

The Week 1 integration suite adds nine test methods covering multiple application-level assertions.

The initial combined suite passed all 93 tests in 9.353 seconds.
The final integrated suite contains 107 passing tests.

Historical verification results are recorded in:

```text
docs/evidence/week1_verification.md
```

## Development Status

| Task | Status |
|---|---|
| W1-T1 Repository and scaffold | Complete |
| W1-T2 Flask application and database | Complete |
| W1-T3 Base user interface | Complete |
| W1-T4 Registration and authentication | Complete |
| Person 2 security module integration | Complete |
| W1-T5 Secure document upload and listing | Complete |
| W1-T6 Secure owner document preview | Complete |
| W1-T7 Joint verification and documentation | Technical verification complete |
| Person 2 final integration | Complete |

Fresh-clone verification was completed on application baseline 51ae4a6.

Results:

- 84 security unit tests passed.
- 19 end-to-end application checks passed.
- No broken dependencies detected.
- Sensitive local files excluded from Git.
- Independent database initialization completed.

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

## Planned Security Features

The following mechanisms are not fully implemented in Week 1:

- Random document-sharing links.
- Link expiration.
- Maximum document view limits.
- Password-protected sharing links.
- Link revocation.
- Document deletion workflow.
- Rate-limiting enforcement.
- Account lockout.
- Visible watermarking.
- Hidden watermarking using steganography.
- TOTP-based two-factor authentication.
- CSRF protection.
- Automated security alerts.
- EXIF metadata stripping.

## Known Security Limitations

- PDF validation reduces risk but does not guarantee comprehensive sanitization.
- Legitimate interactive PDFs may be rejected.
- PDF processing deadlines are cooperative rather than hard execution timeouts.
- Native browser PDF preview is not equivalent to isolated server-side rendering.
- Flask multipart parsing may temporarily spool plaintext to disk before encryption.
- SQLite and filesystem operations are not fully atomic together during crashes or unexpected failures.
- Database metadata and audit records are not encrypted by the document storage mechanism.
- Audit records are not tamper-proof.
- Browser previews cannot prevent screenshots or retention of viewed content.
- Common-password screening is not implemented.
- Neutral authentication errors do not eliminate timing-based username enumeration.
- Previously copied valid session cookies may remain usable after logout.
- POST and SameSite alone do not provide comprehensive CSRF protection.
- HTTPS and Secure session cookies are required for deployment.
- Physical mobile device compatibility has not been independently verified.
- Automated tests verify specified scenarios, not every possible vulnerability.

This application is an academic prototype and is not currently production-ready.

## Development Workflow

Before beginning a development task:

```powershell
git checkout main
git pull --ff-only origin main
git status
```

Development rules:

- Use separate development branches.
- Stage only intended files.
- Review and test functionality before committing.
- Merge through reviewed pull requests.
- Never force-push shared branches.
- Coordinate changes to database schemas and shared interfaces.
- Never commit environment keys, databases, uploaded documents or virtual environments.
- Use synthetic documents for security tests.
- Do not expose personal information or complete session cookie values in evidence.
- Keep Flask debug mode disabled during ordinary testing.
- Perform security tests only against authorized local environments.

See HANDOFF.md for completed milestones, responsibilities and the Week 2 starting point.

## Academic Information

- University: NUST
- School: SEECS
- Course: CS-353 Information Security
- Project: Secure Document Drop
- Group: 08