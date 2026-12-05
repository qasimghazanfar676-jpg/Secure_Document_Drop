Project Handoff
Done
Week 1 - Task 1: Repository and Scaffold
- Created and configured the Python virtual environment.
- Installed and verified all required libraries.
- Generated requirements.txt.
- Created and verified .gitignore.
- Created .env.example.
- Generated and validated local secret keys.
- Created the project directory structure.
- Added .gitkeep placeholder files.
- Created README.md and HANDOFF.md.
- Initialized the local Git repository.
- Created the private GitHub repository.
- Successfully pushed the initial commit to main.
- Person 2 confirmed successful repository cloning and setup.
Status: Completed.
Week 1 - Task 2: Flask Application and Database
Implemented and locally tested by Person 1:
- Flask application configuration in app.py.
- Environment-based secret key management.
- Startup protection against missing SECRET_KEY.
- Database schema in schema.sql.
- Database helper functions in db.py.
- Automatic database connection cleanup.
- Foreign key enforcement.
- UTC timestamp generation.
- Client IP retrieval.
- Database initialization command.
- Basic home route.
W1-T2 Verification Results
- Home route returns HTTP 200: PASS
- Debug mode disabled: PASS
- Repeated database initialization: PASS
- Four database tables verified: PASS
- All 33 column names verified: PASS
- Foreign key enforcement: PASS
- Invalid foreign key insertion rejected: PASS
- Database connection reuse: PASS
- Automatic database connection cleanup: PASS
- Missing SECRET_KEY protection: PASS
- Preliminary SQL source-code review: PASS
- Git ignore rules verified: PASS
- Pull request #2 merged into main: PASS
- Local main synchronized with origin/main: PASS
- Post-merge database initialization: PASS
- Post-merge application HTTP 200 response: PASS
- Merged local development branch safely deleted: PASS
W1-T2 Git Information
- Development branch: p1/w1-t2-flask-database
- Implementation commit: 9b4bb87
- Pull request: #2
- Merge commit: 495d4e0
- Local development branch: Safely deleted after merge verification
Status: Completed, merged into main and verified after integration.
Week 1 - Task 3: Base User Interface
Implemented and locally tested by Person 1:
- Created templates/base.html as the reusable master template.
- Created static/style.css for consistent responsive styling.
- Created templates/_csrf.html as a reusable CSRF placeholder.
- Created templates/home.html as the application landing page.
- Created templates/error.html as the reusable error template.
- Updated app.py to render the home page.
- Implemented Jinja template inheritance.
- Implemented session-dependent navigation.
- Implemented reusable flash notifications.
- Added a POST-based logout form.
- Added responsive styling for navigation, forms, cards, tables and buttons.
- Added visible keyboard focus indicators.
- Implemented generic HTTP 403, 404, 413 and 500 error handlers.
- Preserved Jinja automatic HTML escaping.
- Verified that templates do not contain safe filters.
- Used local CSS without external frameworks or CDN dependencies.
W1-T3 Verification Results
Verification	Result
Base template compilation	PASS
Static CSS delivery	PASS
Home page HTTP 200 response	PASS
Guest navigation	PASS
Simulated authenticated navigation	PASS
Guest navigation hidden during simulated authentication	PASS
Protected navigation hidden for guests	PASS
Logout form uses POST	PASS
Success flash notification	PASS
Error flash notification	PASS
Warning flash notification	PASS
Script payload escaped	PASS
No Jinja safe filters	PASS
Empty CSRF placeholder	PASS
HTTP 403 error handler	PASS
HTTP 404 error handler	PASS
HTTP 413 error handler	PASS
HTTP 500 error handler	PASS
Unknown route returns HTTP 404	PASS
Unexpected exception returns HTTP 500	PASS
Internal exception message hidden	PASS
Traceback hidden from HTTP response	PASS
Custom 404 page browser verification	PASS
Visible responsive layout at 400px	PASS


All 13 consolidated automated interface and template security checks passed successfully.

Responsive design was visually verified using Chrome DevTools at a 400 x 800 pixel viewport.

The unexpected internal server error test confirmed that technical exception details were available in the server terminal but were not exposed in the HTTP response.
W1-T3 Files Created
- templates/base.html
- static/style.css
- templates/_csrf.html
- templates/home.html
- templates/error.html
W1-T3 Files Modified
- app.py
- README.md
- HANDOFF.md
W1-T3 Git Information
- Development branch: p1/w1-t3-base-ui
- Implementation commit: 733514a
- Pull request: #3
- Merge commit: ade8b95
- Repository security verification: PASS (ignored paths, targeted local key checks and staged whitespace review)
- Commit and push: Completed
- Pull request and merge: Completed
- Local main synchronization: PASS
- Post-merge application verification: 5/5 PASS
- Post-merge database initialization: PASS
- Local development branch: Safely deleted after merge verification
Status: Completed, merged into main and verified after integration.
Week 1 - Task 4: Registration and Login
Implemented and locally tested by Person 1:
- Created auth.py with a Flask authentication Blueprint.
- Implemented reusable hash_password() and check_password() functions using salted bcrypt.
- Validated username format, password length (10 characters minimum, 72 UTF-8 bytes maximum) and confirmation on the server.
- Rejected duplicate usernames using the database uniqueness constraint and a generic error response.
- Implemented /register and /login with parameterized SQL.
- Returned the same HTTP 401 message for an unknown username and an incorrect password.
- Cleared previous session state and stored only user_id on successful login.
- Implemented POST-only /logout and rejected GET logout with HTTP 405.
- Created reusable login_required decorator without a next redirect parameter.
- Configured HttpOnly=True, SameSite=Lax and Secure=False for local HTTP.
- Implemented /dashboard with authentication protection, a parameterized user lookup and stale-session rejection.
- Created register.html, login.html and dashboard.html using the shared base template and stylesheet.
- Registration and login forms include the reusable CSRF placeholder; the existing logout form also uses it.
- Added Week 2 rate-limiting/audit hooks and Week 3 TOTP integration hooks.
W1-T4 Verification Results
- Initial account creation and bcrypt verification: 6/6 PASS.
- Reusable bcrypt helper tests, including random salts and the 72-byte limit: 8/8 PASS.
- Registration validation, duplicate usernames and regression tests: 15/15 PASS.
- Login verification: 13/13 checks passed across the original and corrected isolated tests.
- Session management: all 10 checks verified, including authenticated navigation rechecked during logout testing.
- POST logout and navigation: 12/12 PASS.
- Authentication decorator: 8/8 PASS using temporary routes and simulated sessions.
- Session cookie configuration and emitted attributes: 8/8 PASS.
- Protected dashboard and stale-session handling: 10/10 PASS.
- Browser verification: invalid credentials rejected, successful login displays the dashboard, HttpOnly and SameSite=Lax confirmed, Secure unchecked for localhost, and dashboard access blocked after logout.
- Actual local demo account password storage: 5/5 PASS, including bcrypt prefix, 60-character hash length and password verification.
- SQL source review: registration INSERT, login SELECT and dashboard SELECT all parameterized.
The original identical-login-response test failed when using a shared client with possible leftover flash messages. A corrected test with independent clients produced identical HTTP 401 response bodies. No application code change was required for that issue.

The automated registration and authentication tests used isolated temporary databases where applicable. Browser tests created a disposable demonstration account in the actual local database. No actual key, password hash or complete session cookie value is recorded in this handoff.
W1-T4 Files Created
- auth.py
- templates/register.html
- templates/login.html
- templates/dashboard.html
W1-T4 Files Modified
- app.py
- README.md
- HANDOFF.md
W1-T4 Git Information
- Development branch: p1/w1-t4-authentication
- Implementation and local verification: Completed
- Final targeted SQL and password storage review: Completed
- Repository security verification: Pending
- Commit and push: Pending
- Pull request and merge: Pending
- Post-merge verification and local branch cleanup: Pending
Status: Implementation and local verification completed. Git integration is pending.
Person 2 Security Module Review
Person 2 has pushed initial cryptography and upload validation modules to GitHub.
Branch Information
- Development branch: feature/p2-security-modules
- Reviewed commit: 4f68119
- Merge into main: Pending
Contributed Source Files
- security/init.py
- security/crypto.py
- security/validation.py
- tests/init.py
- tests/test_security.py
Testing evidence was also included in the branch.
Static Code Review Results
The following mechanisms were identified in the initial implementation:
- ChaCha20-Poly1305 authenticated encryption.
- Environment-based encryption key retrieval.
- 256-bit encryption key validation.
- Random 96-bit nonce generation.
- Ciphertext tampering detection.
- File extension allow-list validation.
- Filename sanitization.
- Path traversal filename rejection.
- Magic byte verification.
- Image verification using Pillow.
- Basic encryption and upload validation unit tests.
These mechanisms have been reviewed at source-code level. Their runtime behaviour has not yet been independently verified by Person 1.
Required Corrections Before Integration
- Implement the agreed encrypted file storage interface.
- Provide save_encrypted(data).
- Provide load_decrypted(stored_name).
- Provide delete_file(stored_name).
- Provide the agreed TamperedFileError exception.
- Bind encrypted files to their stored filenames using associated authenticated data.
- Change the maximum allowed file size from 10 MB to 5 MB.
- Follow the agreed validate_upload(file_storage) interface.
- Return the agreed validation tuple.
- Normalize JPEG extensions where required by the interface.
- Follow the module filenames and function signatures specified in the updated Technical Workplan PDF.
- Provide the required audit, rate-limiting and watermarking skeleton modules.
- Improve PDF structural validation.
- Replace the invalid positive PDF test with a genuine PDF.
- Add additional encryption and file validation tests.
- Use isolated test keys instead of relying on personal environment keys.
An explicit image pixel-count or dimension limit was also recommended to reduce resource exhaustion risks.

Person 2 has been informed that corrections are required before the pull request can be approved and merged. The updated Technical Workplan PDF (Secure_Document_Drop_Technical_Workplan.pdf), containing the shared module interfaces, has been sent to Person 2. Corrections are in progress; an updated implementation has not yet been independently reviewed.
Integration Status
- Initial branch push: Verified
- Initial source-code review: Completed
- Compatibility issues: Identified
- Corrections requested: Completed
- Updated implementation: Awaiting review
- Independent runtime verification: Pending
- Pull request approval: Pending
- Merge into main: Pending
Person 1 has completed W1-T3 and locally verified W1-T4 independently. W1-T4 can be merged without waiting for Person 2.

The required Person 2 modules must be reviewed, tested and integrated before the dependent document upload and preview tasks.
W1-T5 Integration Checkpoint
Required public interfaces (root-level modules):
# crypto_store.py
save_encrypted(data: bytes) -> str
load_decrypted(stored_name: str) -> bytes
delete_file(stored_name: str) -> None
# load_decrypted raises TamperedFileError for changed or missing files.

# validation.py
validate_upload(file_storage) -> tuple[bool, str, bytes | None]
# Tuple: (ok, ext_or_error, data); allowed extensions jpg, png, pdf.

# audit.py
log_event(link_id: int | None, action: str, ip: str, detail: str | None = None) -> None
- Confirm corrected files, exact signatures and expected return values; inspect encryption, storage, error handling and the 5 MB upload limit.
- Run independent tests on the corrected branch before approval; do not overwrite Person 2's work.
- Confirm the required skeleton modules (crypto_store, validation, audit, ratelimit, watermark) are present. Actual validation and encrypted storage must work for W1-T5 acceptance.
- Merge only after successful review and testing, synchronize main and verify the integrated application.
- Do not begin W1-T5 until this dependency is satisfied.
How to Run or Test
Local Setup
Follow the installation instructions in README.md.

Activate the virtual environment before executing application commands:
.\.venv\Scripts\Activate.ps1
Initialize Database
flask --app app init-db
Expected output:
Database initialized successfully.
Run Application
flask --app app run
Open http://127.0.0.1:5000 in your browser.

The application should display the Secure Document Drop home page with the responsive dark-themed interface.

Stop the server using Ctrl+C.
Verify Home Page
python -c "from app import app; r=app.test_client().get('/'); print('HTTP status:', r.status_code); print('Home heading:', 'Your Documents. Your Control.' in r.get_data(as_text=True))"
Expected output:
HTTP status: 200
Home heading: True
Verify CSS Delivery
python -c "from app import app; r=app.test_client().get('/static/style.css'); print('HTTP status:', r.status_code); print('Content type:', r.content_type)"
Expected output:
HTTP status: 200
Content type: text/css; charset=utf-8
Verify Custom 404 Error Page
While the application is running, open:
http://127.0.0.1:5000/does-not-exist
The application should display:
- HTTP 404 error page
- Page Not Found heading
- Generic error message
- Return to Home button
- Consistent application styling
Verify CSRF Placeholder
python -c "from app import app; t=app.jinja_env.get_template('_csrf.html'); print('Empty CSRF placeholder:', not t.render().strip())"
Expected output:
Empty CSRF placeholder: True
This verifies the reusable placeholder only. Actual CSRF protection is scheduled for Week 3.
Verify Jinja Templates
Get-ChildItem templates -Recurse -Filter *.html |
Select-String -Pattern '\|\s*safe\b'
Expected result: No output.

This checks the current HTML templates for the safe filter that bypasses automatic escaping.
Verify Mobile Responsiveness
1. Open the home page in Chrome.
2. Open Developer Tools using F12.
3. Enable Responsive mode using Ctrl+Shift+M.
4. Set the viewport width to 400 pixels.
5. Verify that visible navigation, headings, buttons and cards fit within the viewport.
Physical mobile device testing is optional at this checkpoint.
Verify Authentication (W1-T4)
Run the application locally and use a disposable account:
1. Visit /register and create a valid account; confirm redirection to /login.
2. Try an incorrect password and unknown username; both should show Invalid username or password.
3. Log in correctly; confirm redirection to /dashboard and the correct username.
4. In Chrome DevTools > Application > Cookies, verify HttpOnly is checked, SameSite is Lax and Secure is unchecked on localhost. Do not capture the cookie value.
5. Use Logout; revisit /dashboard and verify redirection to /login.
6. Confirm GET /logout returns HTTP 405 (the normal logout form uses POST).
For a targeted SQL source review:
Select-String -Path auth.py, app.py -Pattern 'execute\(' -Context 0,12
Expected: registration INSERT with three placeholders, login SELECT by username with one placeholder, dashboard SELECT by user ID with one placeholder. Values are passed separately as tuples.
Instructions for Person 2
W1-T2 and W1-T3 have been merged into main and verified. W1-T4 is locally verified but not yet merged.

Before starting a new development task, ensure that your working tree is clean, then synchronize your local main branch:
git checkout main
git pull origin main
flask --app app init-db
Do not switch branches if doing so would risk losing uncommitted changes.

The following shared database functions are available in db.py:
- get_db()
- close_db()
- init_db()
- utcnow_str()
- client_ip()
The following database tables are available:
- users
- documents
- links
- audit_log
Use the agreed database schema and function signatures when implementing security modules.

Each developer maintains a separate local database and local environment keys.

Follow the exact public module interfaces specified in the updated Technical Workplan PDF.

After W1-T4 is merged and verified, synchronize main again to retrieve the shared authentication implementation. Continue correcting the security modules on your own development branch; do not merge incompatible modules.
Current Limitations
- Registration and basic authentication are implemented; rate limiting, account lockout, audit integration and TOTP are pending.
- Neutral login errors reduce response-based enumeration but timing differences may still exist.
- Password policy does not yet reject common passwords.
- Flask sessions are signed, not encrypted; logout does not revoke previously copied valid cookies server-side.
- Secure cookie attribute is intentionally disabled for local HTTP; enable it for HTTPS deployment.
- POST alone does not prevent CSRF. The reusable CSRF template remains a placeholder until Week 3.
- Dashboard authentication is implemented; document/link ownership authorization is pending.
- Upload navigation and dashboard document features are placeholders until W1-T5.
- Document upload, encryption integration and upload size enforcement are pending.
- The home page describes planned security capabilities rather than fully operational mechanisms.
- Template escaping and targeted SQL tests are not a comprehensive application security audit.
- Person 2's security modules are pending corrections, independent runtime verification and integration. W1-T5 must not begin before the required modules are approved and merged.
- Physical mobile device compatibility has not been independently verified; W1-T3 layout testing was visual at 400px.
- The browser may request a favicon that has not yet been implemented.
- Navigation visibility alone is not a backend authorization mechanism.
Week 1 Progress
Task	Description	Status
W1-T1	Repository and Scaffold	Completed
W1-T2	Flask Application and Database	Completed and Merged
W1-T3	Base User Interface	Completed and Merged
W1-T4	Registration and Login	Implemented and Locally Verified; Git Integration Pending
W1-T5	Upload Page and Document List	Blocked by Person 2 Module Integration
W1-T6	Owner Document Preview	Pending
W1-T7	Joint Week 1 Verification	Pending


Unfinished
- Complete W1-T4 repository security verification.
- Stage, commit and push W1-T4 development branch.
- Create and merge W1-T4 pull request.
- Complete W1-T4 post-merge verification, local branch cleanup and partner handoff.
- Review Person 2's corrected security modules against the updated Technical Workplan PDF.
- Execute independent security module tests and merge approved modules.
- W1-T5: Upload page and document list (blocked until required modules are integrated).
- W1-T6: Owner document preview.
- W1-T7: Joint Week 1 verification and week1-done tag.
- Integrate real rate limiting, account lockout and audit functionality as scheduled.
- Implement TOTP and actual CSRF protection in Week 3.
Notes
- Never commit the .env file or actual secret keys.
- Never commit confidential documents or local databases.
- Never commit the virtual environment.
- Never expose plaintext passwords or encryption keys.
- Person 1 handles application development and access control.
- Person 2 handles cryptography, file validation and security assurance.
- Both developers must follow the agreed module interfaces.
- Coordinate any changes to shared interfaces.
- Pull the latest main before starting a new task.
- Use separate development branches for each task.
- Push completed and verified work through pull requests.
- Do not force-push shared development branches.
- Coordinate all database schema changes.
- Run security tests only against the local application.
- Keep debug mode disabled during normal local testing.
- Do not expose internal exception details in HTTP responses.
- Do not mark planned security mechanisms as operational before implementation and verification.