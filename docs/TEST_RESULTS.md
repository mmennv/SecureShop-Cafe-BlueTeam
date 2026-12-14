# Automated and browser test results

| Run | PASS | FAIL | ERROR | SKIPPED | Evidence |
|---|---:|---:|---:|---:|---|
| Original suite, elevated only for loopback sockets | 47 | 0 | 1 | 0 | [Baseline output](../evidence/baseline-unittest.txt) |
| Final suite with optional SignXML dependency | 64 | 0 | 0 | 0 | [Final output](../evidence/final-unittest.txt) |
| Chrome browser smoke cases | 6 | 0 | 0 | 0 | [Browser output](../evidence/browser-smoke.txt) |

The original sandbox attempt executed 11 unit tests and could not bind the two HTTP server classes. The baseline above is the full re-run on loopback. The original error was a connection reset in the concurrent passkey case. Final regression passed every test on Python 3.14.2 with SQLite 3.53.0.

The Chrome run used version 158.0.8127.108 at `http://localhost:8001`, a virtual CTAP2 device with user verification and emulated Cairo coordinates, and an isolated 390px viewport for mobile navigation. The browser suite never left the disposable café. Install Playwright in an optional developer environment and run `node tests/browser_smoke.cjs` from the project directory with port 8001 free. The script uses the installed Chrome path on macOS unless `CHROME_EXECUTABLE_PATH` is set.

| Example HTTP check | Observed assertion |
|---|---|
| Missing or invalid CSRF, including non-ASCII value | 403 |
| Duplicate form/query parameter | 400 |
| Initial filtered catalogue visit | 200 with HttpOnly session cookie and no redirect |
| Customer requesting Admin | 403 |
| Non-owner requesting a receipt | 404 |
| Insufficient credit or ineligible coupon | 400, with transaction rollback and state checks |
| Signed, mapped SAML with enrolled MFA | 303 to `/mfa`, account remains 401 until local completion |
| Untrusted SAML flow or replay | 403 |
| SAML metadata with no configured integration | 404 |

SAML tests are SKIPPED if the optional `requirements-saml.txt` is unavailable. The final run included it. Live IdP, SMTP, real authenticators, Safari and physical mobile checks are MANUAL VERIFICATION REQUIRED. See the [browser checklist](MANUAL_BROWSER_CHECKLIST.md) and [Lab 9](LAB_9_SCAN_REPORT.md).

## Independent final verification

A fresh Python environment was created outside the project, then the documented optional SAML dependency set was installed. Python 3.14.2 and SQLite 3.53.0 were used. All workloads created their own disposable database. Tests used actual loopback connections.

```sh
review_env="$(mktemp -d)"
python3 -m venv "$review_env"
"$review_env/bin/python" -m pip install -r requirements-saml.txt
"$review_env/bin/python" -m pip check
"$review_env/bin/python" -m unittest discover -s tests -v
```

| Run | Pass | Fail | Error | Skipped | Elapsed |
|---|---:|---:|---:|---:|---:|
| Previous release, independently rerun | 64 | 0 | 0 | 0 | 10.691 s |
| Expanded final source suite | 76 | 0 | 0 | 0 | 19.398 s |

The full case outcomes and protected-route observations were extracted from the run transcripts. HTTP outbox data, personal identifiers and credential material were omitted. [64-test baseline](../evidence/final-verification/baseline-unittest.txt) · [76-test run](../evidence/final-verification/final-unittest.txt) · [Observed HTTP and state](../evidence/final-verification/secure-http.txt)

The first Chrome attempt timed out waiting for the account heading after successful registration and confirmation. The browser script now waits explicitly for the login POST, checks the redirect and reports recent same-origin methods, paths and statuses without URL queries. Two successive instrumented reruns passed all six checks each. The original timeout's cause was not established. [First passing rerun](../evidence/final-verification/browser.txt) · [Second passing rerun](../evidence/final-verification/browser-repeat.txt)

## Completion audit from the supplied Final 2 ZIP

The supplied ZIP was unpacked into a new directory, its 94 project files matched the prior verified release, and its documented application and optional SAML dependencies were installed into a new temporary Python 3.14.2 environment with SQLite 3.53.0. `pip check` reported no broken requirements. Both runs used test accounts, disposable databases and loopback sockets.

| Run | Exact test command from its working copy | Pass | Fail / Error / Skip | Elapsed |
|---|---|---:|---|---:|
| Supplied Final 2 extraction | `python -m unittest discover -s tests -v` | 76 | 0 / 0 / 0 | 11.193 s |
| Completion release | `python scripts/record_secure_evidence.py` invokes the same discovery command | 83 | 0 / 0 / 0 | 14.235 s |
| Chrome 158 with virtual CTAP2 and 390px viewport | `node tests/browser_smoke.cjs` with `APP_PYTHON` set to the new environment | 6 | 0 / 0 / 0 | Browser smoke cases passed |

Added evidence covers the independent RFC 6238 TOTP vectors, source-wide login quota, equal registration hash work, account-scoped passkey listing and enrollment expiry, distinct checkout keys, and SAML operator linking, unlinking and the writer-lock boundary. [Baseline](../evidence/completion/baseline.txt) · [Full secure-side evidence](../evidence/completion/secure-suite.txt) · [Browser](../evidence/completion/browser.txt)

## Topic evidence revision

| Run | Command | Pass | Fail / Error / Skip |
|---|---|---:|---|
| Independent Completion ZIP in a fresh venv | `python scripts/record_secure_evidence.py` | 83 | 0 / 0 / 0 |
| Additional protected-route HTTP checks | `python -m unittest discover -s tests -p test_topic_http_evidence.py -v` | 6 | 0 / 0 / 0 |
| Expanded suite plus topic evidence | `python scripts/record_topic_evidence.py --output-dir evidence/reproduced-topics` | 89 | 0 / 0 / 0 |

The new cases cover profile CSRF no-op, privilege fields on the profile and staff rejection, owner-only order history, invalid discount boundaries, insufficient credit without a cart, order, inventory or coupon side effect, and invalid quantity with stored-cart preservation. The structured summary also captures HTTP outcomes of selected unchanged regression cases. [Fresh baseline log](../evidence/topic-verification/baseline.txt) · [Full sanitized case log](../evidence/topic-verification/secure-tests.txt) · [HTTP observations and methods](../evidence/topic-verification/summary.md)

## Paired evidence verification

| Run | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: |
| Prior archive replay | 94 | 0 | 0 |
| Prior development branch replay at `47cb00d` | 105 | 0 | 0 |
| Full current unittest suite (16.450 s) | 136 | 0 | 0 |
| Protected security topics | 46 | 0 | 0 |
| Paired comparisons | 46 | 0 | 0 |

```sh
python -m tests.naive_secure_evidence.run_all --output-dir evidence/reproduced-pairs
```

All 105 baseline case names recur in the passing current output. The command reran both static scanners and verified the archived passive ZAP report's source hashes. The strict paired gate returned exit 0.

[Baseline cases](../evidence/final-quality-gate/baseline-105.txt) · [Current test output](../evidence/final-quality-gate/secure-tests.txt) · [Paired results](FINAL_PAIRED_EVIDENCE_REPORT.md)
