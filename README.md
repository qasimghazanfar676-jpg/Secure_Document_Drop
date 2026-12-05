
# Secure Document Drop

## Project Overview

Secure Document Drop is a web-based information security application developed for the CS-353 Information Security course at NUST SEECS.

The application aims to allow users to securely upload and share confidential documents through controlled, temporary access links.

## Planned Features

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

## Technology Stack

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

## Local Setup (Windows)

### 1. Clone the repository

```powershell
git clone https://github.com/qasimghazanfar676-jpg/Secure_Document_Drop.git
cd Secure_Document_Drop
```

### 2. Create a virtual environment

```powershell
python -m venv .venv
```

### 3. Activate the virtual environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```powershell
python -m pip install -r requirements.txt
```

### 5. Generate local environment configuration

Run the following command once, only if the .env file does not already exist:

```powershell
python -c "import secrets; from pathlib import Path; Path('.env').write_text('SECRET_KEY=' + secrets.token_hex(32) + '\nDOC_KEY=' + secrets.token_hex(32) + '\nDATABASE_PATH=instance/app.db\n', encoding='utf-8')"
```

Do not overwrite existing keys or commit the .env file.

Each developer maintains separate local environment keys and a separate local database.

### 6. Verify dependencies

```powershell
python -c "import flask, bcrypt, pyotp, qrcode, flask_wtf, flask_limiter, PIL, cryptography, dotenv; print('All libraries imported successfully')"
```

## Security Rules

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

## Database Initialization

Initialize the local SQLite database:

```powershell
flask --app app init-db
```

This creates instance/app.db with four tables:

- users
- documents
- links
- audit_log

Each developer maintains a separate local database using the shared schema.sql file.

Running the initialization command again does not delete existing records.

## Running the Application

Start the Flask development server:

```powershell
flask --app app run
```

Open http://127.0.0.1:5000 in your browser.

Press Ctrl+C in the terminal to stop the server.

The development server must only be used for local testing.

## Current Application Structure

```text
Secure_Document_Drop/
├── app.py
├── db.py
├── schema.sql
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── HANDOFF.md
├── templates/
│   ├── .gitkeep
│   ├── base.html
│   ├── home.html
│   ├── error.html
│   └── _csrf.html
├── static/
│   ├── .gitkeep
│   └── style.css
├── tests/
│   └── attacks/
└── docs/
    └── evidence/
```

The .env, .venv, instance and uploads directories or files are excluded from version control as applicable.

## User Interface

The application uses server-side rendering with Flask and Jinja.

### Base Template

The base.html template provides:

- Shared navigation bar
- Session-dependent navigation
- Reusable flash notifications
- Shared page structure
- Consistent footer
- Local CSS stylesheet integration

### Home Page

The home page introduces the application and its planned security capabilities:

- Encrypted storage
- Controlled access
- Identity protection
- Document watermarking
- Audit monitoring
- Access revocation

### Responsive Design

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

### Error Handling

The application provides custom error pages for:

| HTTP Status | Description |
|-------------|-------------|
| 403 | Access Denied |
| 404 | Page Not Found |
| 413 | File Too Large |
| 500 | Internal Server Error |

Generic error responses prevent unnecessary disclosure of internal application details.

Detailed unexpected errors remain available in server-side logs rather than being exposed through HTTP responses.

## Development Status

### W1-T1: Repository and Scaffold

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

### W1-T2: Flask Application and Database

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

#### Verification Results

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

### W1-T3: Base User Interface

Implementation and local verification completed.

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

#### Verification Results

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

### Remaining Week 1 Tasks

- W1-T4: Registration and login
- W1-T5: Upload page and document list
- W1-T6: Owner document preview
- W1-T7: Joint Week 1 verification

## Current Limitations

- User registration and authentication are not implemented yet.
- Backend authentication and authorization will be implemented in subsequent tasks.
- Login, registration, dashboard and upload navigation links are placeholders until their routes are implemented.
- Document upload and encryption integration will be implemented in W1-T5.
- Actual upload size enforcement will be implemented in W1-T5.
- CSRF token generation and server-side validation will be implemented in Week 3.
- The home page describes planned security capabilities rather than fully operational mechanisms.
- Template escaping tests do not establish comprehensive application-wide XSS protection.
- Person 2's security modules are pending corrections, runtime verification and integration.
- Physical mobile device compatibility has not been independently verified.

## Development Workflow

Before starting a new development task, synchronize the local main branch:

```powershell
git checkout main
git pull origin main
```

Ensure that the working tree is clean before switching branches.

Create a separate development branch for each task.

Implement and verify the assigned functionality locally before committing and pushing.

Submit completed work through a pull request for review and integration.

Both developers must follow the module filenames, function names, parameters, return types and exceptions defined in the agreed Workplan PDF.

## Academic Information

- University: NUST
- School: SEECS
- Course: CS-353 Information Security
- Project: Secure Document Drop
- Group: 08
