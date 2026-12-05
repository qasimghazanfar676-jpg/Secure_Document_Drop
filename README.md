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
- HTML and CSS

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

Run the following command once:

```powershell
python -c "import secrets; from pathlib import Path; Path('.env').write_text('SECRET_KEY=' + secrets.token_hex(32) + '\nDOC_KEY=' + secrets.token_hex(32) + '\nDATABASE_PATH=instance/app.db\n', encoding='utf-8')"
```

Do not overwrite existing keys or commit the .env file.

### 6. Verify dependencies

```powershell
python -c "import flask, bcrypt, pyotp, qrcode, flask_wtf, flask_limiter, PIL, cryptography, dotenv; print('All libraries imported successfully')"
```

## Security Rules

- Never commit secret keys or environment files containing secrets.
- Never commit uploaded documents or local databases.
- Use parameterized SQL queries.
- Store passwords using bcrypt.
- Perform security attack tests only against the local application.
- Use separate Git branches for development tasks.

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

## Development Status

### W1-T1: Repository and Scaffold

Completed.

### W1-T2: Flask Application and Database

Implemented and locally tested:

- Flask application configuration
- Environment-based secret key management
- Missing secret key startup protection
- SQLite database schema
- Foreign key enforcement
- Database connection reuse and automatic cleanup
- UTC timestamp helper
- Client IP helper
- Repeatable database initialization
- Basic home route

Authentication, document sharing, encryption integration and the user interface are pending.


## Academic Information

- University: NUST
- School: SEECS
- Course: CS-353 Information Security
- Project: Secure Document Drop
- Group: 08
