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

## Development Status

The initial project scaffold is under development.
Application initialization and execution instructions will be added once the Flask application and database have been implemented.

## Academic Information

- University: NUST
- School: SEECS
- Course: CS-353 Information Security
- Project: Secure Document Drop
- Group: 08
