# Attack 1 - SQL Injection

## Objective
Demonstrate the difference between unsafe SQL string construction
and secure parameterized SQL queries.

## Environment
- Baseline commit: 7972714
- Branch: p1/w3-t3-sqli-demo
- Synthetic test accounts
- Isolated temporary SQLite databases
- No production data or external targets

## Vulnerable Comparison
An isolated SQLite teaching fixture constructs a SQL query
by concatenating untrusted username input.

Observed results:
- Untrusted input altered SQL syntax.
- SQLite rejected the malformed query.
- Authentication bypass was not demonstrated.

## Secure Comparison
The actual secure Flask login route was tested using a genuine
session-bound CSRF token.

Observed results:
- HTTP 401 returned for malformed username input.
- No authenticated or pending authentication session created.
- Synthetic account preserved.
- Legitimate credentials successfully authenticated.
- Unauthorized dashboard access blocked.
- Failed authentication recorded in the audit log.
- No successful login event recorded for rejected input.
- Authentication response cache protection retained.

## Defence
Parameterized SQL queries separate executable SQL instructions
from untrusted user input.

## Test Results
- Total tests: 5
- Passed: 5
- Failed: 0
- Errors: 0
- Execution time: 4.658 seconds

## Reproduction
Run from the repository root:

    python -m unittest discover -s tests/attacks -p "test_attack1_sqli.py" -v

## Evidence
- [Vulnerable comparison](attack1-vulnerable.png)
- [Secure comparison](attack1-secure.png)

## Application-Level Comparison

The actual demo login route was exercised in a disposable
copy of vulnerable_app using a temporary database.

Observed results:
- Baseline parameterized login returned HTTP 401.
- Simulated SQL execution fault returned HTTP 500.
- No unauthorized session was established.
- Legitimate login remained functional.

The demo runner's isolation safeguards were retained.

## Limitations

The SQLite teaching fixture demonstrates actual SQL syntax
manipulation. The route-level test uses simulated SQL fault
injection to verify application error handling.

Neither test demonstrates a successful authentication bypass
or actual SQL injection through the demo login route.

Password verification was preserved.
No production security controls were removed.
