# Changed files and source provenance

The original archive remains the historical source. This checkout has new local commits, beginning from the sanitized baseline source and implementation. It does not contain the archive’s Git history, databases, environment, virtual environment, raw comparison transcripts or runnable comparison service.

| File | Change |
|---|---|
| `app.py` | Common headers, strict form/query handling, safer sessions and confirmation, Admin/owner policy enforcement, newsletter transactions, SAML flow, rate reservations and factor-state repairs. |
| `auth_security.py` | Carried forward Argon2id and TOTP support. |
| `blue_security.py` | Bounded behavior parsing, configured Haversine threshold. |
| `passkey_security.py` | Strict credential object checks and counter monotonicity. |
| `security.js` | Carried forward browser timing, WebAuthn and geolocation. Café styles and label changes are in `app.py`. |
| `authorization.py`, `authorization_demo.py` | Six models, deny-overrides, staff/owner policies and fixed café case data. |
| `saml_security.py`, `manage_saml.py` | Optional signed federation and operator-managed identity links. |
| `.env.example`, `requirements*.txt`, `run_all_tests.sh` | Install and config paths for app, optional SAML and optional scanners. |
| `scripts/seed_demo.py` | Fresh-only demo database with generated local passwords and general coupon. |
| `scripts/scan_static.sh`, `rules/fstring-sql.yml`, `tests/scan_fixtures/fstring-sql.py` | Bandit and Semgrep workflow with static rule controls. |
| `scripts/scan_zap_baseline.sh` | Local-only passive ZAP workflow using a disposable Docker café. |
| `tests/test_app.py`, `tests/test_blue_security.py` | Preserved original regressions. Improved HTTP fixture isolation, response cleanup and replay assertion. |
| `tests/test_authorization.py`, `tests/test_release_flows.py`, `tests/test_migrations.py`, `tests/test_saml.py` | Lab policies, actual management and commerce flows, legacy safety and offline signed SAML coverage. |
| `tests/browser_smoke.cjs` | Real Chrome browser smoke and virtual CTAP2 validation. |
| `README.md`, `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md` | Launch, real café component map and trust analysis. |
| `docs/FULL_PROJECT_GAP_ANALYSIS.md`, `docs/FINAL_REQUIREMENTS_CHECKLIST.md`, `docs/PHASE_1_SUMMARY.md`, `docs/PHASE_2_SUMMARY.md`, `docs/BLUE_TEAM_IMPLEMENTATION_SUMMARY.md` | Baseline and final status by requirement and implementation area. |
| `docs/SECURITY_DESIGN_BLUE_TEAM.md`, `docs/SECURITY_DESIGN_BLUE_TEAM.pdf`, `docs/SECURITY_COVERAGE.md`, `scripts/build_design_report.py` | Editable design, coverage matrix, paginated PDF and optional PDF generator. |
| `docs/LAB_7_AUTHORIZATION_GUIDE.md`, `docs/LAB_8_SAML_GUIDE.md`, `docs/LAB_9_SCAN_REPORT.md` | Lab implementation and operational verification guides. |
| `docs/ATTACK_EVIDENCE.md`, `docs/REMEDIATION_REPORT.md`, `docs/TEST_RESULTS.md`, `evidence/` | Defense evidence, outcomes and run metadata. |
| `docs/MANUAL_BROWSER_CHECKLIST.md`, `docs/DEMO_SCRIPT.md`, `docs/DEMO_RUNBOOK.md`, `docs/QA_PREP.md`, `docs/RED_TEAM_FINDINGS_TEMPLATE.md`, `docs/THIRD_PARTY_CREDITS.md` | Demo, individual explanation, external verification and credits. |

Superseded Arabic quick-start and historical evidence instructions remain in the original archive. The live release uses the current README and reports so the team follows the verified configuration.

## Final verification revision

- `app.py`, `passkey_security.py` and `saml_security.py` now check canonical detail routes, passkey parse errors and authenticator structure, and signed SAML authentication context/expiry.
- `tests/test_release_flows.py`, `tests/test_blue_security.py`, `tests/test_saml.py` and `tests/browser_smoke.cjs` cover these boundaries and produce clearer status-only diagnostics.
- `evidence/final-verification/` stores the independent baseline, expanded regression run, Chrome output, scans and scoped HTTP observations.
- `docs/FINAL_SECURITY_VERIFICATION.md` and `docs/FINAL_DEMO_CHECKLIST.md` supplement the updated requirements, evidence, design, labs, browser and handoff documentation.

## Completion audit revision

- `app.py` adds the source-wide login budget and computes registration password hashing outside the writer lock.
- `manage_saml.py` accepts operator input before opening the SQLite write transaction while preserving role and uniqueness checks.
- `tests/test_completion_evidence.py` adds seven targeted regressions. `tests/test_app.py` uses deterministic invalid MFA input in the existing lockout test. `scripts/record_secure_evidence.py` records unittest statuses without outbox or cookie logs.
- `docs/SECURITY_COVERAGE.md` adds per-topic test methods, findings and paired status. `scripts/build_design_report.py` renders the traceability table in the design PDF. `docs/EXTERNAL_VERIFICATION_HANDOFF.md` assigns open checks.
- `evidence/completion/` includes the independent baseline, full results, latest Chrome run, scanner output and sanitized historical outcome inventory.

## Topic evidence revision

- `scripts/record_topic_evidence.py` and `tests/security_topic_catalog.json` match the 35 requested items to actual named suite cases and export a topic index, gap report and sanitized HTTP observations.
- `tests/test_topic_http_evidence.py` adds six protected-route state checks. `tests/test_app.py` and `tests/test_saml.py` annotate selected existing assertions with sanitized structured observations.
- `docs/SECURITY_EVIDENCE_RELEASE.md` summarizes this version. The coverage, attack evidence, test report, requirement map and Lab 9 report link to `evidence/topic-verification/`.
- The application, schema, styling and deployment defaults are unchanged.

## Final Blue Team quality-gate follow-up

- `scripts/record_topic_evidence.py` now verifies the latest scanner artifacts and returns a nonzero status when required paired evidence is absent. The catalogue maps all 46 requested topics.
- `scripts/scan_static.sh` and `scripts/scan_zap_baseline.sh` record hashes for their source inputs.
- The protected tests add session-expiry, exact WebAuthn origin and RP-ID, and last-unit concurrency checks.
- `tests/test_control_comparisons.py` measures offline baseline records and the real protected registration and login response.
- `evidence/final-quality-gate/` contains the 89-case baseline, 94-case suite and two executed offline baseline comparisons, scanner and browser outputs, and genuine failed gate status. Application code and schema were preserved.
