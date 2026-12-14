# Lab 9 scan and remediation report

## Bandit

`./scripts/scan_static.sh` ran Bandit 1.9.4 over nine production and operator Python files. The initial scan reported B405 in `saml_security.py`. The standard-library XML import generates SP-owned metadata and AuthnRequests. Incoming assertions use the configured `lxml` parser and SignXML, so the B405 result was a false positive for this import. The code now records a narrow, reviewed suppression with its rationale. The final scan reported **0 findings, exit 0**. This count includes the one explained suppression. [Tool result](../evidence/scans/bandit.json)

## Semgrep

Semgrep 1.189.0 evaluated the local rule in `rules/fstring-sql.yml`. The rule looks for SQL f-strings passed directly or through simple local assignments to SQLite calls. Its static fixtures expect both f-string patterns to match and bound SQL to pass. Final result **1 test group passed, 9 app/operator files scanned, 0 findings, exit 0**. The rule is a pattern check for the intended Python/SQLite constructs. It cannot guarantee detection of every dynamic SQL form. [Rule results](../evidence/scans/semgrep-rule.txt) · [JSON scan](../evidence/scans/semgrep.json)

## OWASP ZAP passive baseline

ZAP 2.17.1 ran in Docker with the café, both using one local-only network namespace and a fresh container-local database. The first completed scan returned **exit 2** with one informational category and a warning that the spider expected 200 at the initial catalogue URL and received 303. The first page now sets the server-generated session cookie directly on the normal page response. The new integration test verifies a first visit to the filtered catalogue receives 200 with an HttpOnly cookie. A rescan ran without that crawler-start warning.

**Rescan exit 2.** ZAP logged **59 passing rules, zero fail-class findings, three warning-class alerts**. The JSON classifies the alerts below as informational. It saw four session responses, one authentication request, and one catalogue attribute candidate.

| Alert | Review |
|---|---|
| 10111 · Authentication Request Identified | Passive categorization of the expected login POST. The app requires session state and CSRF and returns generic credential errors. |
| 10112 · Session Management Response Identified | Passive categorization of the opaque session cookie. It is HttpOnly and SameSite on loopback. HTTPS deployments add Secure and HSTS. |
| 10031 · User Controllable HTML Element Attribute | The finding references the fixed `coffee` catalogue category. The selection is restricted to an allowlist and selects a fixed CSS class. Links are built from constant category slugs and URL-encoded search text. App tests cover escaped dynamic content. Review did not confirm XSS. |

The passive run is an anonymous public-page crawl. Authenticated Admin/order security, enrolled factors and live federated login are assessed separately. Loopback HTTP deliberately omits HSTS. CSP, framing, cache rules, nosniff and geolocation permissions are covered by HTTP tests. [First console](../evidence/scans/zap-before/zap-console.txt) · [Rescan HTML](../evidence/scans/zap-after/zap.html) · [Rescan JSON](../evidence/scans/zap-after/zap.json)

## Dependency audit

pip-audit 2.10.1 reported **no known vulnerabilities** for the resolved app and optional SAML dependencies at audit time. The audit covers packages with published advisory data. [JSON result](../evidence/scans/pip-audit.json)

## Final independent review

Bandit and Semgrep were rerun against the updated source with the same versions and scan scope. Both returned zero findings, and the Semgrep rule tests passed. pip-audit again reported no known vulnerabilities in the resolved application and optional SAML dependencies. [Static scan run](../evidence/final-verification/static/static-status.txt) · [Bandit JSON](../evidence/final-verification/static/bandit.json) · [Semgrep JSON](../evidence/final-verification/static/semgrep.json) · [Dependency audit](../evidence/final-verification/pip-audit.json)

ZAP 2.17.1 finished the passive containerized local crawl with **exit 2**, **59 passing rules**, **0 fail-class findings** and **3 alerts classified informational in JSON**. Each alert was reviewed against the actual server response path:

| Alert | Observed request | Disposition |
|---|---|---|
| 10031 | `GET /?category=coffee` | **False positive for the observed potential XSS.** ZAP supplied no executable evidence. The value selects a fixed CSS class from an allowlist. The request field never becomes the URL slug. Safe text containing quotation marks, angle brackets and an ampersand stayed escaped in the rendered attribute. An unlisted category selected the fixed default. Both HTTP checks returned 200 with existing CSP. |
| 10111 | `POST /login` | **Informational, expected.** This identifies a real authentication request containing an email and password field. Valid state applies CSRF and a local session. The defensive suite checks uniform invalid login responses and rate limiting. |
| 10112 | `GET /`, `GET /robots.txt`, `GET /sitemap.xml` | **Informational, expected.** Cookie observations point to the normal guest session issued before page dispatch. The cookie is opaque and HttpOnly with SameSite=Lax. The passive scan used loopback HTTP. Secure-cookie behavior is configured for HTTPS and checked separately from ZAP. |

No CSP exceptions were introduced to resolve alerts. The safe rendering test and actual scan reports document the discrepancy between the scanner's category warning and the application output. [Actual scan HTML](../evidence/final-verification/zap/zap.html) · [Actual scan JSON](../evidence/final-verification/zap/zap.json) · [Observed HTTP checks](../evidence/final-verification/secure-http.txt)

## Completion audit

Bandit 1.9.4 reported zero issues and Semgrep 1.189.0 returned zero app findings and passing static fixtures. pip-audit again reported no known vulnerabilities for the resolved runtime and optional SAML set. [Static runs](../evidence/completion/static/static-status.txt) · [Dependency results](../evidence/completion/pip-audit.json)

ZAP 2.17.1 ran again with the same isolated Docker loopback setup. It reported **59 passing rules, zero failures and three informational alert categories** and exited 2. The authentication-request and session-response observations are expected categorizations. The catalogue attribute observation `10031` again pointed to a fixed category. Review of the allowlist and rendered HTTP response yielded a false positive for the sampled attribute. A separate Chrome check passed after these scans. No security headers changed in this revision. [ZAP console](../evidence/completion/zap/zap-console.txt) · [ZAP JSON](../evidence/completion/zap/zap.json) · [ZAP HTML](../evidence/completion/zap/zap.html)

## Topic evidence revision rescan

Bandit 1.9.4 and Semgrep 1.189.0 both returned 0 for the unchanged app source and local Semgrep rule controls. ZAP 2.17.1 ran in the private Docker loopback setup and reported 59 rule passes, 0 failures and three informational categories. The latest 10112 category had three observed responses. Alert 10111 identifies the login route, and 10031 remains the catalogue category candidate reviewed against the allowlisted category and encoded search text. No authenticated-time or external service scans were run in this stage. [Static status](../evidence/topic-verification/static/static-status.txt) · [ZAP console](../evidence/topic-verification/zap/zap-console.txt) · [ZAP JSON](../evidence/topic-verification/zap/zap.json) · [ZAP HTML](../evidence/topic-verification/zap/zap.html)

## Blue Team-only quality gate rescan

`./scripts/scan_static.sh <scan-dir>/static` ran Bandit and Semgrep again. Both reported zero findings across nine Python files and the Semgrep rule controls passed. `./scripts/scan_zap_baseline.sh <scan-dir>/zap` yielded ZAP exit 2, 59 passing rules, zero fail-class findings and three informational categories. The catalogue attribute alert remains a reviewed false positive for that sampled attribute. The authenticated-route assertions were executed by the separate local test suite. Both scan workflows now include their source hashes, and the runner checks them against the current inputs before accepting each scan.

[Static summary](../evidence/final-quality-gate/static/static-status.txt) · [Semgrep controls](../evidence/final-quality-gate/static/semgrep-rule.txt) · [ZAP console](../evidence/final-quality-gate/zap/zap-console.txt) · [ZAP JSON](../evidence/final-quality-gate/zap/zap.json)
