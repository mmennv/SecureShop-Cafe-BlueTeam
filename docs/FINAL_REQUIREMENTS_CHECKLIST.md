# Final requirements checklist

- [x] Isolated, runnable Python/SQLite café project and fresh-demo provisioning.
- [x] Architecture, threat model, Phase 1 and Phase 2 documentation.
- [x] Core e-commerce paths exercised with a disposable DB.
- [x] Lab 7 policy and HTTP verification for six authorization models.
- [x] Lab 8 disabled-by-default integration and offline signed assertions.
- [x] Lab 9 source and static rule scans and a passive Docker baseline workflow. Execution and alerts are in the [scan report](LAB_9_SCAN_REPORT.md).
- [x] Secure-side regression evidence, remediation record and sanitized package.
- [x] 12-minute demo script and team handoff.
- [ ] Comprehensive physical-device and accessibility testing, live SAML IdP and live SMTP confirmation. See the [manual browser checklist](MANUAL_BROWSER_CHECKLIST.md).
- [ ] Additional course-topic mapping and any historical instructor feedback, once records are supplied.
- [ ] Paired naive-versus-secure evidence for every taught topic. [Paired evidence gate](FINAL_PAIRED_EVIDENCE_REPORT.md).
- [ ] Team contribution history and live course Q&A.

See the [rubric and requirement map](FULL_PROJECT_GAP_ANALYSIS.md) for implementation, evidence and status for each item.

Latest independent verification passed all 64 baseline tests and all 76 final tests. [Final security verification](FINAL_SECURITY_VERIFICATION.md) uses the requested status labels. [Demo checklist](FINAL_DEMO_CHECKLIST.md) covers the team handoff.

- [x] Verify the user-supplied Final 2 archive in a fresh SAML-enabled Python environment and pass the expanded 83-test suite.
- [x] Update per-topic source, test names, method, measured results, historical references and paired evidence status.
- [x] Exercise Chromium passkey flow again and re-run Bandit, Semgrep, pip-audit and passive ZAP.
- [ ] Use the [external handoff](EXTERNAL_VERIFICATION_HANDOFF.md) for owners and evidence requirements of items that remain pending.

## Final security evidence revision

- [x] Reproduce all 83 Completion ZIP tests in a fresh Python/SAML environment.
- [x] Run six added protected-route tests and the full 89-test suite.
- [x] Trace all 35 requested topics to secure-side checks, and publish JSON, Markdown and sanitized evidence.
- [x] Repeat local static and passive scanning. Classify ZAP alerts and retain the original scanner logs.
- [ ] Obtain current, independently executed paired naive and secure evidence accepted by the course. The [scope and gap table](../evidence/topic-verification/gaps.md) marks this separately for each topic.
- [ ] Complete the [Blue Team external and human-only handoff](EXTERNAL_VERIFICATION_HANDOFF.md), including unavailable instructor records.

[Latest verification status](SECURITY_EVIDENCE_RELEASE.md)

## Blue Team-only final quality gate

- [x] Reproduce the 105-case branch baseline and rerun all 105 original cases in the current 136-test suite.
- [x] Map all 46 requested topics, including verified static and passive scan artifacts tied to the scanned source.
- [x] Record terminal HTTP outcomes and state checks for session expiry and three simultaneous last-unit checkout rounds.
- [x] Current paired evidence. All 46 scoped comparisons passed with strict exit 0.
- [x] Final verified ZIP. Reproduce the checks from an extraction of `SecureShop-Cafe-BlueTeam-FINAL-VERIFIED.zip`.

The independent Red Team exercise and report are **OUT OF SCOPE** for this Blue Team checklist. [Gate evidence and reproduction commands](BLUE_TEAM_FINAL_QUALITY_GATE.md)
