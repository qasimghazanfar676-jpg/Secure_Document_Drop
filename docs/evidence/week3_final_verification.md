# Week 3 Final Integrated Verification

Date: 2026-12-14
Project: Secure Document Drop
Course: CS-353 Information Security, Group 08
Branch: p1/w3-t7-final-verification

## Verification Results

- Full regression: 568 tests executed, 567 passed, 0 failed, 1 optional OCR skip.
- Runtime: 153.992 seconds.
- Full regression exit code: 0.
- Dependency check: PASS (no broken requirements).
- Git diff check: PASS.
- Attack 4 focused tests: 7 passed.
- Attack 4 mutation testing: 7/7 caught, no survivors.

## Commands

python -m unittest discover -s tests -t . -q
python -m pip check
python tests/attacks/mutation_w3_attack4.py
git diff --check

## Integration Regression Resolved

PNG/JPEG uploads are sanitized and re-encoded before encryption.
Attack 4 tests were updated to compare decrypted stored bytes and
recorded sizes against the validated, sanitized image.
Mutation U6 was updated to cover the additional format check.
All seven mutants were caught.
No production upload-validation control was weakened.

## Evidence

Six controlled demonstrations are documented in:
docs/evidence/attack1.md through docs/evidence/attack6.md.

Testing used synthetic data and isolated local test clients or
disposable comparison fixtures. Live two-server browser
verification has not been established.

## Limitations

This is a localhost academic prototype, not a production service.
Automated tests do not prove the absence of all vulnerabilities.
Watermarks cannot prevent copying or screenshots.

## Remaining Milestone Requirements

- Review and merge the finalization pull request.
- Verify the merged revision from a clean clone.
- Obtain partner approval.
- Create and push week3-done only after approval.
