# Project Handoff

## Done

### Week 1 - Task 1: Repository and Scaffold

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

### Week 1 - Task 2: Flask Application and Database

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

### Verification Results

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

## How to run or test

### Local Setup

Follow the installation instructions in README.md.

### Initialize Database

```powershell
flask --app app init-db
```

### Run Application

```powershell
flask --app app run
```

Open http://127.0.0.1:5000 in your browser.

### Instructions for Person 2

After Person 1 confirms that W1-T2 is merged into main,
switch to your local main branch and synchronize:

```powershell
git checkout main
git pull origin main
flask --app app init-db
```

Make sure your working tree is clean before switching branches.

The following shared database functions are available in db.py:

- get_db()
- close_db()
- init_db()
- utcnow_str()
- client_ip()

Use the agreed schema and function signatures when
implementing security modules.

Each developer maintains a separate local database
and local environment keys.

## Unfinished

- Complete final W1-T2 schema and repository verification.
- Push and merge W1-T2 into main.
- W1-T3: Base user interface.
- W1-T4: Registration and login.
- W1-T5: Upload page and document list.
- W1-T6: Owner document preview.
- W1-T7: Joint Week 1 verification.
- Integrate Person 2's security modules.

## Notes

- Never commit the .env file or actual secret keys.
- Never commit confidential documents or local databases.
- Person 1 handles application development and access control.
- Person 2 handles cryptography, file validation and security assurance.
- Both developers must follow the agreed module interfaces.
- Pull the latest main before starting a new task.
- Use separate development branches for each task.
- Push completed and verified work through pull requests.
- Coordinate all database schema changes.
- Run security tests only against the local application.
