# Blue Team final quality gate

**Official basis.** CET431 project description §§1–8 and supplied Labs 7–9. The archive contained no earlier lab materials. This assessment covers Phase 1 and Phase 2 Blue Team implementation, local checks and documentation. Independent Red Team activity is outside the assessment and did not contribute to the gate outcome.

| Gate | Result | Evidence |
|---|---|---|
| Baseline archive replay | PASS · 157 files matched the working baseline. All 94 tests and the two original comparisons reproduced from the extracted Desktop archive. | [Original suite](../evidence/final-quality-gate/baseline-94.txt) · [Original 44 gaps](../evidence/final-quality-gate/baseline-44-checklist.md) |
| Current secure implementation and local regressions | PASS · 136/136, no skips. All 105 original named cases passed. Application, schema, styling and deployment settings unchanged. | [Suite](../evidence/final-quality-gate/secure-tests.txt) |
| Current branch baseline | PASS · reproduced 105/105 tests and 15 pairs at `47cb00d`. | [Baseline test output](../evidence/final-quality-gate/baseline-105.txt) · [31 original gaps](../evidence/final-quality-gate/baseline-31-checklist.md) |
| Requested secure-side topics | PASS · 46 indexed, with mapped test or scanner evidence. Browser and external validation have separate labels. | [JSON](../evidence/final-quality-gate/results.json) · [Topic coverage](../evidence/final-quality-gate/summary.md) |
| Session expiry, origin/RP and stock race | PASS · expired session returns 401, incorrect Origin/RP is rejected in direct validation, and exactly one buyer receives the last item in each of three simultaneous checkout rounds. | [Recorded outcomes](../evidence/final-quality-gate/summary.md#captured-http-results) · [Case log](../evidence/final-quality-gate/secure-tests.txt) |
| Lab 9 Bandit, Semgrep and passive ZAP | PASS · matching source hashes, no static findings, three informational ZAP categories, zero fail-class alerts | [Lab 9 report](LAB_9_SCAN_REPORT.md) |
| Browser | PASS · Chrome local virtual-device smoke. Physical passkey and Safari/mobile checks remain pending. | [Browser log](../evidence/final-quality-gate/browser.txt) |
| Current naive/secure pairs | **PASS · 46 scoped comparisons passed, 0 failures and 0 pending.** The strict runner returned exit 0. | [Per-topic paired status](FINAL_PAIRED_EVIDENCE_REPORT.md) |
| Final-verified release archive | The qualifying release is `SecureShop-Cafe-BlueTeam-FINAL-VERIFIED.zip`. Use the command below on a fresh extraction to verify it. | [Acceptance output](../evidence/final-quality-gate/paired.md) |
| Hardware, live provider, instructor feedback and contribution records | **PENDING HUMAN/EXTERNAL VERIFICATION** | [Blue Team handoff](EXTERNAL_VERIFICATION_HANDOFF.md) |
| Independent Red Team penetration test and report | **OUT OF SCOPE** | No assessment or assignment in this Blue Team workflow. |

The 31 added comparisons measure explicitly scoped properties using safe educational models. Each model observation is linked to the actual mapped protective checks and any recorded HTTP responses. The two SQLite comparisons also measure literal binding and atomic visibility directly. The gate applies to the properties and evidence scopes listed in the paired report.

## macOS reproduction

Use a separate demo database created by following the [README](../README.md#run-on-macos). The test runner provisions disposable loopback fixtures itself. Install the optional developer scanners and SAML requirements in an isolated environment before starting.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-saml.txt -r requirements-scans.txt
python -m tests.naive_secure_evidence.run_all --output-dir evidence/reproduced-pairs
```

The command reruns Bandit and Semgrep including their read-only fixture controls. It revalidates the archived passive ZAP report against the current application source hashes. For a fresh passive scan, run `./scripts/scan_zap_baseline.sh <scan-dir>/zap` and supply `--scan-dir <scan-dir>` to the runner. Strict exit 0 records a pass for all 46 topics. Exit 2 reports incomplete paired coverage.
