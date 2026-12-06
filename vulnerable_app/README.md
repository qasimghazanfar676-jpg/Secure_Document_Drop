# vulnerable_app - deliberately insecure demo copy

**Local testing only.** This folder is used to demonstrate each attack against a weak version first, then
against the secure application, as the attack-test plan requires. Never deploy it, never expose it to a network
and never put real documents or real passwords in it.

## Safety rules

- Binds to `127.0.0.1:5001` only (hard-coded in `run_vulnerable.py`). The secure app uses port 5000.
- Own database (`vulnerable_app/instance/vulnerable.db`), own upload folder (`vulnerable_app/uploads/`) and own
  random keys (`vulnerable_app/.env`, created on first run). All of these are ignored by Git.
- Synthetic test data only.

## Run

```powershell
python vulnerable_app\run_vulnerable.py
```

## Current state

Baseline copy of the Week 1 application (the verified `main` commit recorded in the pull request).
It is **not weakened yet**. Weaknesses are added one attack at a time, with the secure version kept
unchanged in the project root. The copy is refreshed from `week2-done` as the workplan requires.

| Attack | Weakness to add in this copy | Owner | When |
|---|---|---|---|
| 1 SQL injection | string-built SQL in login | Person 1 | Week 3 |
| 2 Brute force and token guessing | no lockout or rate limit (already true until Week 2) | Person 2 | Week 3 |
| 3 IDOR | remove owner check | Person 1 | Week 3 |
| 4 Malicious upload | skip `validate_upload`; use the client filename as path | Person 2 | Week 3 |
| 5 Race condition | non-atomic view count | Person 1 | Week 3 |
| 6 Missing CSRF token | no CSRF check | Person 1 | Week 3 |

Evidence goes in `docs/evidence/attackN-vulnerable.png`, `attackN-secure.png` and `attackN.md`.
