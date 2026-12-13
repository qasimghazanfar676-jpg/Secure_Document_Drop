# Attack 2 — Login and Recipient Rate Controls

## Project and scope

Secure Document Drop — CS-353 Information Security, Group 08.

This evidence covers synthetic localhost application tests only. No real accounts,
credentials, tokens, or public targets were used. The secure application and
disposable comparison copies were exercised with Flask test clients; no server
listener or browser session was started in this run.

## Tested revision and setup

- Base revision: `83c1876`.
- Working branch: `p2/w3-evidence-attack2`.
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
.\.venv\Scripts\python.exe -W error::DeprecationWarning -m unittest tests.test_ratelimit tests.test_week2_integration tests.test_alerts tests.test_recipient_access tests.attacks.test_attack2_comparison -v
```

Observed result: **107 tests passed, 0 failures, 43.372 seconds**.

The passing assertions verify:

- Four failed password attempts do not lock an account; the fifth locks it for
  15 minutes. A correct password while locked receives HTTP 401 and does not
  create an authenticated session. After expiry, a correct password succeeds.
- Ten synthetic failed login POSTs from one address receive HTTP 401; the
  eleventh receives HTTP 429. Unknown usernames do not increment a real
  account's failure counter.
- Five failed events produce one global `ALERT` row. Its detail is fixed
  metadata; attempted passwords and token values are not stored.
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
| Lock after five failures; reject correct password while locked | `test_lockout_correct_password_and_expiry` in `tests/test_week2_integration.py` |
| Login rate returns 429 | `test_ten_synthetic_login_failures_then_429` in `tests/test_week2_integration.py` |
| Recipient unknown-token rejection and rate control | `test_recipient_rate_budget_shared_across_tokens_and_methods` and `test_unknown_token` |
| Five-failure `ALERT` audit evidence | `test_lockout_correct_password_and_expiry`; alert behavior also covered by `tests/test_alerts.py` |
| One-control-at-a-time vulnerable comparisons | `tests/attacks/test_attack2_comparison.py` |
| Tests detect control regressions | `tests/attacks/mutation_w3_attack2.py` |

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

1. `attack2-secure.png`: run the focused secure lockout, failed-login limit,
   and recipient-token limit tests in PowerShell. Capture the window showing
   the command, all three test names, and the final `OK` result.
2. `attack2-vulnerable.png`: run the disposable comparison test command above.
   Capture the `OBSERVED` lines for all three variants and the final `OK` result.

The automated commands above do not start the two required localhost servers.
Do not label these terminal screenshots as live-browser or port-based evidence.
