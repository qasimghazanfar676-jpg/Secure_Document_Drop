# vulnerable_app - deliberately insecure demo copy

**Local testing only.** This folder is used to demonstrate each attack against a weak version first, then
against the secure application, as the attack-test plan requires. Never deploy it, never expose it to a network
and never put real documents or real passwords in it.

## Safety rules

- Binds to `127.0.0.1:5001` only (hard-coded in `run_vulnerable.py`). The secure app uses port 5000.
- Own database (`vulnerable_app/instance/vulnerable.db`), own upload folder (`vulnerable_app/uploads/`) and own
  random keys (`vulnerable_app/.env`, created on first run). All of these are ignored by Git.
- Configuration isolation: the keys are read and validated from `vulnerable_app/.env` only, and the database and
  upload paths are assigned unconditionally. Keys or paths already set in your shell or in the secure app's
  `.env` are ignored. The program refuses to start if its own configuration is missing or invalid.
- No `.env` interpolation: the file is read with `dotenv_values(ENV_FILE, interpolate=False)`, so a `${NAME}`
  reference stays literal text and can never pull a key from the inherited environment.
- Module origin check: before the first request the runner verifies that `app`, `auth`, `audit`, `crypto_store`,
  `db`, `links`, `ratelimit`, `validation` and `watermark` were all loaded from this folder.
- Own session cookie, `vulnerable_session`. Browsers share cookies between ports on the same host, so the
  secure app (cookie `session`) and this copy must never use the same cookie name.
- Synthetic test data only.

## Run

```powershell
python vulnerable_app\run_vulnerable.py
```

Print the configuration it selected (key fingerprints, paths, cookie name; no secrets) without starting the server:

```powershell
python vulnerable_app\run_vulnerable.py --check-config
```

`tests/test_vulnerable_isolation.py` runs this check with synthetic inherited environment variables to prove the
demo copy always selects its own configuration.

## Current state

Baseline copy of the **Week 2** application (`week2-done`: Week 1 plus secure sharing links, link passwords,
revocation and deletion, route authorization, watermarking, login/registration rate limiting, account lockout and
audit logging). Compared with `week2-done` it differs only where the demo needs it:

- `run_vulnerable.py`, the isolation checks and this README (demo-only files);
- `templates/base.html`: the red "VULNERABLE DEMO COPY" banner and the `[VULNERABLE DEMO]` page-title suffix;
- `app.py`: sharing URLs use port 5001 (`http://127.0.0.1:5001/s/<token>`) instead of 5000.

It is **not weakened yet**. Weaknesses are added one attack at a time, with the secure version kept
unchanged in the project root. The copy is refreshed from `week2-done` as the workplan requires.

| Attack | Weakness to add in this copy | Owner | When |
|---|---|---|---|
| 1 SQL injection | string-built SQL in login | Person 1 | Week 3 |
| 2 Brute force and token guessing | remove the login/registration rate limit and the account lockout that the Week 2 baseline now has | Person 2 | Week 3 |
| 3 IDOR | remove owner check | Person 1 | Week 3 |
| 4 Malicious upload | skip `validate_upload`; use the client filename as path | Person 2 | Week 3 |
| 5 Race condition | non-atomic view count | Person 1 | Week 3 |
| 6 Missing CSRF token | no CSRF check | Person 1 | Week 3 |

Evidence goes in `docs/evidence/attackN-vulnerable.png`, `attackN-secure.png` and `attackN.md`.
