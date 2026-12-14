# SecureShop Café

SecureShop Café is a CET431 teaching shop. It uses Python’s HTTP server, SQLite, server-rendered HTML and a small browser script. Customers can confirm an account, maintain a cart, shop with store credit and view their own orders. Administrators manage the catalogue, users and coupons and review security events.

## Run on macOS

Use Python 3.11 or newer with SQLite 3.35 or newer. The verified environment used Python 3.14. From the project directory:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

demo_dir="$(mktemp -d)"
export SECURESHOP_DB="$demo_dir/demo.sqlite"
export SECURESHOP_HOST=127.0.0.1 SECURESHOP_PORT=8001
export SECURESHOP_PUBLIC_ORIGIN=http://localhost:8001
python scripts/seed_demo.py
python app.py
```

Open [the café](http://localhost:8001). The seeder creates fresh, isolated accounts for `alice@demo.test`, `bob@demo.test` and `admin@demo.test`. Copy their generated passwords from the terminal. The public demo coupon is `DEMO10`. A customer starts with $100.00 of demo credit. A plain installation defaults to `http://localhost:8000` and `secureshop.db` if you omit the variables. Passkeys require the hostname `localhost`. Stop the server with Ctrl+C.

For registration, follow the confirmation URL from your mailbox or from the development server’s terminal. The development outbox prints credential-bearing confirmation links and newsletter coupons. Use test accounts and keep that terminal output private. In configured SMTP mode the app verifies TLS and reports relay failures without printing the message. Starting the app with a separate database path keeps the submitted test data and any real local data isolated.

## Configuration

| Setting | Default / use |
|---|---|
| `SECURESHOP_DB` | `secureshop.db` beside the app. Point this at a fresh path for demos. |
| `SECURESHOP_HOST`, `SECURESHOP_PORT` | `127.0.0.1`, `8000`. |
| `SECURESHOP_PUBLIC_ORIGIN` | `http://localhost:<port>`. Set to your actual origin for registration mail. |
| `SECURESHOP_HTTPS` | Off. Set to `1` behind an HTTPS-terminating proxy for secure cookies and HSTS. |
| `SECURESHOP_RISK_GATE_ENFORCE` | Off. When enabled, users who enrolled a passkey must complete the passkey and café location/time gate after password or SAML and any enrolled MFA. |
| `SECURESHOP_RISK_RADIUS_KM` | 50. Radius around the Cairo demo coordinates. |
| `SECURESHOP_SMTP_*` | Optional verified SMTP-over-TLS relay. See [.env.example](.env.example). |
| `SECURESHOP_SAML_*` | Optional. See the [SAML guide](docs/LAB_8_SAML_GUIDE.md). |
| `SECURESHOP_ADMIN_EMAIL`, `SECURESHOP_ADMIN_PASSWORD` | Optional operator bootstrap for a new address. The password must contain at least 12 characters. Omit both when using the demo seeder. |

## Tests and scanners

```sh
python -m pip install -r requirements-saml.txt  # enables offline signed IdP tests
./run_all_tests.sh                             # temporary databases and loopback servers

python -m pip install -r requirements-scans.txt
./scripts/scan_static.sh
pip-audit -r requirements-saml.txt
./scripts/scan_zap_baseline.sh                 # optional Docker Desktop, Docker images required
```

The scan scripts write reports under `evidence/scans/` by default. The [Lab 9 report](docs/LAB_9_SCAN_REPORT.md) records the actual runs. See the [manual browser checklist](docs/MANUAL_BROWSER_CHECKLIST.md) for Chromium, Safari and device checks.

If startup reports an address in use, stop your other local app or change the port and public origin together. If passkeys fail, check the exact localhost origin, user verification and any location permission. If the optional risk gate locks out an enrolled demo user because of Cairo hours or geography, set `SECURESHOP_RISK_GATE_ENFORCE=0` for the next demonstration. Keep the intended policy enabled when verifying the gate itself.

## Project documents

- [Architecture](docs/ARCHITECTURE.md) and [threat model](docs/THREAT_MODEL.md)
- [Phase 1](docs/PHASE_1_SUMMARY.md), [Phase 2](docs/PHASE_2_SUMMARY.md) and [requirement-by-requirement assessment](docs/FULL_PROJECT_GAP_ANALYSIS.md)
- [Security design report](docs/SECURITY_DESIGN_BLUE_TEAM.pdf), [coverage matrix](docs/SECURITY_COVERAGE.md), [defense evidence](docs/ATTACK_EVIDENCE.md) and [remediation report](docs/REMEDIATION_REPORT.md)
- [Lab 7 authorization](docs/LAB_7_AUTHORIZATION_GUIDE.md), [Lab 8 SAML](docs/LAB_8_SAML_GUIDE.md) and [Lab 9 scanning](docs/LAB_9_SCAN_REPORT.md)
- [Demo and Q&A](docs/DEMO_SCRIPT.md), [Red Team handoff](docs/RED_TEAM_FINDINGS_TEMPLATE.md) and [changed files](docs/CHANGED_FILES.md)

## Final verification

The independent clean-environment baseline passed 64 tests. The expanded release passed 76 tests, and Chrome completed the localhost passkey flow with a virtual authenticator. See [final status and remaining verification](docs/FINAL_SECURITY_VERIFICATION.md) and the [demo checklist](docs/FINAL_DEMO_CHECKLIST.md). For a live IdP on macOS, use the [SAML setup](docs/LAB_8_SAML_GUIDE.md#macos-live-idp-test) with a controlled provider and disposable accounts.

### Completion audit

The supplied **Final 2** ZIP was extracted and passed 76/76 tests in a fresh environment. This release adds seven tests, for 83/83 in the completion suite. To produce a scoped report without the test dev-outbox and request logs, run:

```sh
source .venv/bin/activate
python -m pip install -r requirements-saml.txt
python scripts/record_secure_evidence.py
```

See the [83-test report](evidence/completion/secure-suite.txt), [per-topic coverage matrix](docs/SECURITY_COVERAGE.md), and [handoff for live and human-only checks](docs/EXTERNAL_VERIFICATION_HANDOFF.md). Historical naive/secure outcomes are identified by revision and remain separate from the current release's observed protected-side results.

### Produce topic-indexed security evidence

From the project directory with the virtual environment activated and optional SAML dependencies installed, supply the scanner output directory:

```sh
python -m pip install -r requirements-saml.txt
python scripts/record_topic_evidence.py \
  --scan-dir evidence/final-quality-gate \
  --output-dir evidence/reproduced-topics
```

This command reruns the protected-app tests on loopback and checks the archived scanner input hashes against the local source. It writes test statuses, captured HTTP observations and the paired evidence status. Use the scanner commands below to refresh the reports after source changes.

### Final Blue Team quality gate

Use the [macOS scanner and evidence commands](docs/BLUE_TEAM_FINAL_QUALITY_GATE.md#macos-reproduction). The strict runner imports current hashed scanner inputs and writes JSON, the protected results, the 46-topic coverage table and paired status, then returns exit 2 when paired evidence is incomplete. Run `python -m tests.naive_secure_evidence.run_all` to execute the tests and static controls. The latest run passed 136/136 tests and 46/46 indexed secure checks. All 46 scoped pairs passed. [Acceptance report](docs/FINAL_PAIRED_EVIDENCE_REPORT.md)

The strict paired gate passed with exit 0. The release is `SecureShop-Cafe-BlueTeam-FINAL-VERIFIED.zip`. Scope and limitations for the educational models are in the [paired report](docs/FINAL_PAIRED_EVIDENCE_REPORT.md). Independent Red Team work is outside this Blue Team assessment and did not affect that gate.
