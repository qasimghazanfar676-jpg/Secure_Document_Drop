Secure Document Drop
Project Overview
Secure Document Drop is a web-based information security application developed for the CS-353 Information Security course at NUST SEECS.

The application aims to allow users to securely upload and share confidential documents through controlled, temporary access links.
Planned Features
- Encrypted document storage using ChaCha20-Poly1305
- Secure user authentication using bcrypt
- Random and expiring document-sharing links
- Password-protected links
- Document view limits and link revocation
- Visible document watermarking
- Hidden watermarking using steganography
- TOTP-based two-factor authentication
- CSRF protection and secure session configuration
- Rate limiting and account lockout
- Security audit logging and alerting
- Upload validation and EXIF metadata stripping
Technology Stack
- Python
- Flask
- SQLite
- bcrypt
- PyOTP
- QRCode
- Flask-WTF
- Flask-Limiter
- Pillow
- Cryptography
- python-dotenv
- HTML
- CSS
- Jinja
Local Setup (Windows)
1. Clone the repository
git clone https://github.com/qasimghazanfar676-jpg/Secure_Document_Drop.git
cd Secure_Document_Drop
2. Create a virtual environment
python -m venv .venv
3. Activate the virtual environment
.\.venv\Scripts\Activate.ps1
4. Install dependencies
python -m pip install -r requirements.txt
5. Generate local environment configuration
Run the following command once, only if the .env file does not already exist:
python -c "import secrets; from pathlib import Path; Path('.env').write_text('SECRET_KEY=' + secrets.token_hex(32) + '\nDOC_KEY=' + secrets.token_hex(32) + '\nDATABASE_PATH=instance/app.db\n', encoding='utf-8')"
Do not overwrite existing keys or commit the .env file.

Each developer maintains separate local environment keys and a separate local database.
6. Verify dependencies
python -c "import flask, bcrypt, pyotp, qrcode, flask_wtf, flask_limiter, PIL, cryptography, dotenv; print('All libraries imported successfully')"
Security Rules
- Never commit secret keys or environment files containing secrets.
- Never commit uploaded documents or local databases.
- Never store user passwords in plaintext.
- Use parameterized SQL queries.
- Store passwords using bcrypt.
- Never expose internal exception details to users.
- Avoid bypassing Jinja automatic HTML escaping for untrusted content.
- Use POST requests for state-changing operations, except documented protocol-specific requirements.
- Enforce authentication and authorization on the server.
- Perform security attack tests only against the local application.
- Use separate Git branches for development tasks.
- Follow the agreed module interfaces specified in the Workplan PDF.
- Keep Flask debug mode disabled during normal testing.
Database Initialization
Initialize the local SQLite database:
flask --app app init-db
This creates instance/app.db with four tables:
- users
- documents
- links
- audit_log
Each developer maintains a separate local database using the shared schema.sql file.

Running the initialization command again does not delete existing records.
Running the Application
Start the Flask development server:
flask --app app run
Open http://127.0.0.1:5000 in your browser.

Press Ctrl+C in the terminal to stop the server.

The development server must only be used for local testing.
Current Application Structure
Secure_Document_Drop/
|-- app.py
|-- auth.py
|-- db.py
|-- schema.sql
|-- requirements.txt
|-- .env.example
|-- .gitignore
|-- README.md
|-- HANDOFF.md
|-- templates/
|   |-- .gitkeep
|   |-- base.html
|   |-- home.html
|   |-- error.html
|   |-- _csrf.html
|   |-- register.html
|   |-- login.html
|   `-- dashboard.html
|-- static/
|   |-- .gitkeep
|   `-- style.css
|-- tests/
|   `-- attacks/
`-- docs/
    `-- evidence/
This structure reflects the W1-T4 development branch before integration into main.

The .env, .venv, instance and uploads directories or files are excluded from version control as applicable.
User Interface
The application uses server-side rendering with Flask and Jinja.
Base Template
The base.html template provides:
- Shared navigation bar
- Session-dependent navigation
- Reusable flash notifications
- Shared page structure
- Consistent footer
- Local CSS stylesheet integration
Home Page
The home page introduces the application and its planned security capabilities:
- Encrypted storage
- Controlled access
- Identity protection
- Document watermarking
- Audit monitoring
- Access revocation
Responsive Design
The interface uses a consistent dark theme with responsive layouts for desktop and mobile browsers.

The stylesheet provides reusable styling for:
- Navigation bars
- Buttons
- Forms
- Input fields
- Cards
- Tables
- Flash notifications
- Error pages
- Keyboard focus indicators
No external CSS frameworks or CDN dependencies are required.
Error Handling
The application provides custom error pages for:
HTTP Status	Description
403	Access Denied
404	Page Not Found
413	File Too Large
500	Internal Server Error


Generic error responses prevent unnecessary disclosure of internal application details.

Detailed unexpected errors remain available in server-side logs rather than being exposed through HTTP responses.
Authentication and Dashboard
The authentication module in auth.py uses a Flask Blueprint and reusable hash_password(), check_password() and login_required() helpers.
Route	Methods	Behaviour
/	GET	Public home page
/register	GET, POST	Account registration and input validation
/login	GET, POST	Credential verification and session establishment
/logout	POST	Clear the current session and redirect home
/dashboard	GET	Protected dashboard and account lookup


Registration Policy
- Usernames: 3 to 30 ASCII letters, digits or underscores; leading and trailing whitespace is stripped.
- Passwords: at least 10 characters and at most 72 UTF-8 bytes.
- Password confirmation must match.
- No mandatory character classes or common-password blocklist are currently enforced.
- Duplicate usernames are rejected through the database uniqueness constraint and a generic registration error.
- Passwords are stored as salted bcrypt hashes, never as plaintext in the password_hash field.
Login and Sessions
- Incorrect credentials produce the same message: Invalid username or password, with HTTP 401.
- Successful login clears previous session state, stores only user_id and redirects to /dashboard.
- Flask uses a signed, not encrypted, client-side session cookie.
- HttpOnly is enabled and SameSite is Lax; Secure is disabled for localhost HTTP only and must be enabled for HTTPS deployment.
- The dashboard requires authentication and checks that the user still exists in the database.
- Logout clears the current browser session. GET /logout is rejected with HTTP 405.
- All three reviewed application SQL queries use parameter placeholders.
Try the Authentication Flow
1. Initialize the database and start Flask using the commands above.
2. Visit /register and create a disposable local test account using the registration policy.
3. Verify that incorrect credentials are rejected at /login.
4. Log in with valid credentials and confirm the dashboard displays the correct username.
5. Inspect the session cookie attributes in browser Developer Tools without exposing its value.
6. Log out and revisit /dashboard; the application must redirect to /login.
The dashboard currently displays placeholders for document management, sharing links and audit monitoring.
Development Status
W1-T1: Repository and Scaffold
Completed and merged into main.

Implemented:
- Private GitHub repository
- Python virtual environment
- Dependency installation
- Environment configuration
- Git ignore rules
- Project directory structure
- Initial project documentation
- Shared development workflow
W1-T2: Flask Application and Database
Completed, merged into main and verified after integration.

Implemented and locally tested:
- Flask application configuration
- Environment-based secret key management
- Missing secret key startup protection
- SQLite database schema
- Foreign key enforcement
- Database connection reuse
- Automatic database connection cleanup
- UTC timestamp helper
- Client IP helper
- Repeatable database initialization
- Basic home route
Verification Results
- Database initialization: PASS
- Repeated database initialization: PASS
- Four database tables verified: PASS
- All 33 column names verified: PASS
- Foreign key enforcement: PASS
- Invalid foreign key insertion rejected: PASS
- Database connection reuse: PASS
- Automatic database connection cleanup: PASS
- Missing SECRET_KEY protection: PASS
- Preliminary SQL source-code review: PASS
- Home route returns HTTP 200: PASS
- Post-merge application verification: PASS
W1-T3: Base User Interface
Completed, merged through pull request #3 and verified after integration (merge commit ade8b95).

Implemented:
- Reusable base HTML template using Jinja template inheritance
- Session-dependent navigation for guest and authenticated users
- POST-based logout form
- Responsive dark-themed CSS stylesheet
- Reusable styling for forms, buttons, cards and tables
- Flash messages with success, error and warning categories
- Reusable CSRF template placeholder
- Home page displaying planned security capabilities
- Custom HTTP 403, 404, 413 and 500 error pages
- Generic error messages to reduce information disclosure
- Jinja autoescaping for untrusted template content
Verification Results
- Base template compilation: PASS
- Home page returns HTTP 200: PASS
- CSS stylesheet returns HTTP 200: PASS
- Guest navigation rendering: PASS
- Authenticated navigation using simulated sessions: PASS
- Logout form uses POST: PASS
- Success flash notification: PASS
- Error flash notification: PASS
- Warning flash notification: PASS
- HTML escaping of script payload: PASS
- Absence of Jinja safe filters: PASS
- Empty CSRF placeholder: PASS
- HTTP 403 error handler: PASS
- HTTP 404 error handler: PASS
- HTTP 413 error handler: PASS
- HTTP 500 error handler: PASS
- Unknown route returns HTTP 404: PASS
- Internal exception message hidden from HTTP response: PASS
- Traceback hidden from HTTP response: PASS
- Visible responsive layout at 400px: PASS
All 13 consolidated automated interface and template security checks passed successfully.

Responsive layout verification was performed visually using Chrome DevTools at a 400 x 800 pixel viewport.
W1-T4: Registration and Login
Implementation and local verification completed on p1/w1-t4-authentication. Repository security review, commit, pull request, merge and post-merge verification are pending.

Implemented:
- Authentication Blueprint and reusable bcrypt password helpers.
- Server-side username and password validation and duplicate username handling.
- Parameterized registration and login queries.
- Neutral authentication failure responses.
- Session clearing and authenticated user ID storage.
- POST-only logout and reusable login_required decorator.
- Explicit HttpOnly and SameSite=Lax session cookie settings.
- Protected dashboard and stale-session rejection.
- Registration, login and dashboard templates.
- Integration hooks for later rate limiting, audit logging and TOTP.
Verification Results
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
Remaining Week 1 Tasks
- Close W1-T4 through repository review, commit, pull request, merge and post-merge verification.
- W1-T5: Upload page and document list
- W1-T6: Owner document preview
- W1-T7: Joint Week 1 verification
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
Development Workflow
Before starting a new development task, synchronize the local main branch:
git checkout main
git pull origin main
Ensure that the working tree is clean before switching branches.

Create a separate development branch for each task.

Implement and verify the assigned functionality locally before committing and pushing.

Submit completed work through a pull request for review and integration.

Both developers must follow the module filenames, function names, parameters, return types and exceptions defined in the updated Technical Workplan PDF (Secure_Document_Drop_Technical_Workplan.pdf).
Academic Information
- University: NUST
- School: SEECS
- Course: CS-353 Information Security
- Project: Secure Document Drop
- Group: 08