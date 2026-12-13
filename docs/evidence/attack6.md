# Attack 6 — Cross-Site Request Forgery (CSRF)

## Project
Secure Document Drop — CS-353 Information Security

## Objective
Verify that state-changing operations require a valid,
session-bound CSRF token.

## Environment
- Local university project
- Synthetic users and sharing links
- Temporary test databases
- No external targets or production data

## Secure Application

Test module:
`tests/attacks/test_attack6_real_link_csrf.py`

Command:
`python -m unittest tests.attacks.test_attack6_real_link_csrf -v`

Observed results:
- Missing CSRF token: HTTP 400.
- Invalid CSRF token: HTTP 400.
- Existing sharing link remained unchanged in both cases.
- Valid token: legitimate owner revocation succeeded.
- 21 tests passed.

Evidence:
`docs/evidence/attack6-secure.txt`

## Isolated Comparison

Test module:
`tests/attacks/test_attack6_comparison.py`

The disposable Flask teaching fixture deliberately omits CSRF
verification. It is separate from the real application.

Observed results:
- Missing CSRF token: HTTP 204.
- Invalid CSRF token: HTTP 204.
- Synthetic sharing link changed to revoked.
- 2 tests passed.

Evidence:
`docs/evidence/attack6-vulnerable.txt`

## Security Mechanism

The real application uses Flask-WTF CSRFProtect.
State-changing requests require a valid CSRF token.
Invalid or missing tokens are rejected before the
protected route changes application state.

## Conclusion

The secure application rejected requests without valid
CSRF tokens and preserved existing sharing-link state.

The isolated comparison demonstrated the consequence of
omitting CSRF verification.

This comparison does not establish a CSRF vulnerability
in the real application.

## Limitations

- Automated local testing, not a browser-based phishing simulation.
- The comparison is a deliberately isolated teaching fixture.
- Results cover the tested routes and configurations.
