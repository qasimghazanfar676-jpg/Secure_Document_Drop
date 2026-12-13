# Attack 5 - Race Condition

## Objective
Verify that concurrent recipient requests cannot exceed
a sharing link's maximum permitted view count.

## Environment
- Baseline commit: 4e72162
- Branch: p1/w3-t5-race-demo
- Synthetic data
- Disposable SQLite databases
- Independent Flask test clients

## Vulnerable Database Comparison
A multithreaded SQLite teaching fixture reproduces
stale-state behavior using ten concurrent workers.

Observed results:
- Concurrent workers: 10
- Initial count observed by every worker: 0
- Actual final database count: 10
- Stale-state behavior reproduced

## Secure Application Comparison
Ten concurrent requests across five independent trials.

Observed results:
- Total requests: 50
- HTTP 200 responses: 5
- HTTP 410 responses: 45
- Final database view count: 1 per trial
- View-limit violations: 0

## Defence
The claim_link_view function uses an atomic conditional
SQL update to enforce the maximum permitted view count.

## Verification
- Total tests: 2
- Passed: 2
- Failed: 0
- Errors: 0
- Secure concurrency trials: 5/5
- Execution time: 1.821 seconds
- Explicit SQLite connection cleanup verified

## Reproduction
    python -m unittest tests.attacks.test_attack5_race -v

## Evidence
- [Concurrent database fixture](attack5-vulnerable.png)
- [Secure application](attack5-secure.png)

## Scope and Limitations
The comparison uses actual concurrent database operations
rather than a theoretical calculation.

The database fixture uses controlled scheduling and
synthetic data. It is not the vulnerable application's
recipient route.

The secure application uses concurrent Flask test-client
requests rather than live network traffic.

Results demonstrate correctness under tested conditions,
not every possible execution schedule.

No production security controls were modified.
