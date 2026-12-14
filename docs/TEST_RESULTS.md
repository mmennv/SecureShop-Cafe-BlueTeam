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
