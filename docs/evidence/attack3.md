# Attack 3 - Insecure Direct Object Reference (IDOR)

## Objective
Demonstrate unauthorized cross-owner document access and
sharing-link modification when ownership checks are absent.

## Environment
- Baseline commit: 02af0e2
- Branch: p1/w3-t4-idor-demo
- Synthetic users and documents
- Disposable SQLite databases
- Flask test clients
- No external targets or production data

## Vulnerable Comparison
An isolated Flask teaching fixture authenticates synthetic
sessions but does not enforce resource ownership.

Observed results:
- Cross-owner preview returned HTTP 200.
- Synthetic private document content was disclosed.
- Cross-owner revocation returned HTTP 204.
- Revoked state changed from 0 to 1.

## Secure Comparison
The actual secure application enforces owner-scoped queries.

Observed results:
- Cross-owner preview returned HTTP 404.
- Unauthorized document decryption was prevented.
- Cross-owner revocation returned HTTP 404.
- Database state remained unchanged.
- Legitimate owner access returned HTTP 200.
- Owner-specific sharing information remained isolated.

## Defence
Every protected resource lookup verifies the authenticated
user's ownership of the requested resource.

Authentication alone is insufficient. Authorization must
also be enforced for each requested object.

## Security Impact
- Confidentiality: prevents unauthorized document disclosure.
- Integrity: prevents unauthorized sharing-link modification.
- Availability: prevents unauthorized link revocation.

## Verification
- Total tests: 14
- Passed: 14
- Failed: 0
- Errors: 0
- Execution time: 0.750 seconds
- Includes nine inherited authorization regression tests.

## Reproduction
    python -m unittest tests.attacks.test_attack3_idor -v

## Evidence
- [Vulnerable comparison](attack3-vulnerable.png)
- [Secure comparison](attack3-secure.png)

## Scope and Limitations
The vulnerable comparison uses an isolated teaching fixture,
not the repository's existing vulnerable application.

The fixture does not reproduce CSRF or encrypted storage.
Secure route tests use synthetic sessions and mocked decryption.

The comparison demonstrates genuine unauthorized disclosure
and state modification within the teaching fixture.

No production security controls were removed.
Workplan acceptance of the fixture approach remains pending.
