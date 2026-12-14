# Attack 2 - Login and Recipient Rate Controls

## Project and scope

Secure Document Drop - CS-353 Information Security, Group 08.

This evidence covers synthetic localhost application tests only. No real accounts,
credentials, tokens, or public targets were used. The secure application and
disposable comparison copies were exercised with Flask test clients; no server
listener or browser session was started in this run.

## Tested revision and setup

- Base revision: `83c1876`.
- Working branch: `p2/w3-evidence-attack2`.
- Tested branch commit: `5f550da` (the full suite ran against the same code
  immediately before the documentation-only commit).
- Python: repository `.venv` on Windows.
- Secure tests use the application with temporary SQLite databases, upload
  directories, generated synthetic keys, and fresh test-client sessions.
- Each vulnerable comparison creates a fresh temporary copy of `vulnerable_app`,
  generates its own keys, and uses that copy's isolated database, uploads folder,
  and `vulnerable_session` cookie. The runner ignores inherited app keys and paths.
- Each comparison removes exactly one control from the disposable copy:
  account-lockout enforcement, the `/login` rate-limit decorator, or the
  `/s/<token>` rate-limit decorator. Token verification, audit logging, and the
  other controls remain enabled.

## Secure application observations

Command:

```powershell
.\.venv\Scripts\python.exe -W error::DeprecationWarning -m unittest tests.test_ratelimit tests.test_week2_integration tests.test_alerts tests.test_recipient_access tests.attacks.test_attack2_secure tests.attacks.test_attack2_comparison -v
```

Observed result: **109 tests passed, 0 failures, 52.259 seconds**.

Full-suite verification on this branch:

```text
pip check: No broken requirements found.
unittest: Ran 558 tests in 876.469s — OK (skipped=1).
PowerShell measured test-command elapsed time: 880.638 seconds.
```

The one skipped test is the pre-existing optional OCR check.

The passing assertions verify:

- Five failed password attempts lock the account for 15 minutes. A correct
  password while locked receives HTTP 401 and does not create an authenticated
  session. The fifth failure itself creates one global `ALERT`.
- Ten synthetic failed login POSTs from one address receive HTTP 401; the
  eleventh receives HTTP 429. Unknown usernames do not increment a real
  account's failure counter.
- Twenty distinct unknown recipient tokens (GET/POST mix) receive HTTP 404;
  the next request from the same connection address receives HTTP 429.
  Unknown tokens are rejected and recorded as `FAILED` without being stored.

## Isolated one-control-removed observations

Command:

```powershell
.\.venv\Scripts\python.exe -W error::DeprecationWarning -m unittest tests.attacks.test_attack2_comparison -v
```

The command prints the real observations as `OBSERVED` JSON lines:

- **Account lockout enforcement removed:** five wrong-password attempts returned
  `[401, 401, 401, 401, 401]`; the correct password while the database still
  showed an active lock returned `302`; `failed_attempts` remained 5 and one
  successful `LOGIN` event was recorded.
- **Login rate-limit decorator removed:** eleven distinct synthetic unknown
  usernames all returned HTTP 401; none was blocked with 429.
- **Recipient rate-limit decorator removed:** 21 distinct unknown tokens all
  returned HTTP 404, and 21 `FAILED` audit events were recorded. Token
  verification remained active.

The comparison command passed **3 tests**. It runs each weakened version in a
separate temporary process and copy; it does not edit `vulnerable_app/` or the
secure application.

## Mutation evidence

Command:

```powershell
.\.venv\Scripts\python.exe -W error::DeprecationWarning tests\attacks\mutation_w3_attack2.py
```

Observed result: the secure baseline for all five focused tests passed; all five
mutants were caught; **Survivors: none**. Mutants covered lockout enforcement,
login rate limiting, recipient rate limiting, the five-failure alert threshold,
and unknown-token rejection. Mutations were applied only to temporary source
copies.

## Requirement-to-evidence mapping

| Requirement | Evidence |
|---|---|
| Lock after five failures; reject correct password while locked | `test_five_failures_lock_account_reject_correct_password_and_alert` in `tests/attacks/test_attack2_secure.py` |
| Login rate returns 429 | `test_eleventh_failed_login_is_limited` in `tests/attacks/test_attack2_secure.py` |
| Recipient unknown-token rejection and rate control | `test_unknown_tokens_are_rejected_and_rate_limited` in `tests/attacks/test_attack2_secure.py` |
| Five-failure `ALERT` audit evidence | `test_five_failures_lock_account_reject_correct_password_and_alert`; alert behavior also covered by `tests/test_alerts.py` |
| One-control-at-a-time vulnerable comparisons | `tests/attacks/test_attack2_comparison.py` |
| Tests detect control regressions | `tests/attacks/mutation_w3_attack2.py` |

## STRIDE abuse cases and OWASP context

- **Spoofing:** synthetic wrong-password and unknown-user attempts are rejected;
  no real identity or credential was used.
- **Tampering:** unknown/invalid recipient tokens do not resolve to a link and
  produce no document view.
- **Repudiation:** failed attempts and the threshold alert are present in the
  audit log; no password or token is recorded.
- **Information disclosure:** generic login rejection and unknown-token
  rejection are observed; no valid link content is requested.
- **Denial of service:** login/recipient rate limits and account lockout are
  exercised. Lockout can itself be abused to deny a victim access.
- **Elevation of privilege:** correct credentials do not authenticate during
  an active lock, and unknown tokens do not grant document access.

Relevant OWASP Top 10 (2021) context: A01 Broken Access Control (unknown
recipient token), A04 Insecure Design (rate-limit and lockout thresholds), A07
Identification and Authentication Failures (login/lockout), and A09 Security
Logging and Monitoring Failures (failed-event alerting). These tests do not
assess the full OWASP categories.

## Limitations and honest claims

- This run used in-process Flask test clients, not HTTP requests to servers on
  `127.0.0.1:5000` and `127.0.0.1:5001`; it does not prove browser behavior or
  listener/port isolation. Capture separate live localhost evidence before
  presenting the required two-port demonstration.
- The rate limiter uses in-memory per-process counters. It resets on restart
  and is not shared across worker processes. Its key is the connection IP, not
  a verified person's identity; shared NAT/proxy addresses can affect multiple
  people, and multiple source addresses can evade a per-IP budget.
- Account lockout and alert thresholds may allow denial-of-service against a
  victim account or a shared address. These controls are not a substitute for
  monitoring, distributed rate limiting, or account recovery procedures.
- Results cover the tested code paths and synthetic configuration only; they
  do not establish that the system is fully secure.

## Screenshots to capture manually

No PNG files were generated. Use the actual console output, with secrets and
cookies absent, and save screenshots only after capturing them:

1. `attack2-secure.png`: run
   `.\.venv\Scripts\python.exe -W error::DeprecationWarning -m unittest tests.attacks.test_attack2_secure -v`.
   Capture the three observed status lines and final `OK` result.
2. `attack2-vulnerable.png`: run the disposable comparison test command above.
   Capture the `OBSERVED` lines for all three variants and the final `OK` result.

The automated commands above do not start the two required localhost servers.
Do not label these terminal screenshots as live-browser or port-based evidence.
